"""Offline desktop labeller. Run in a trusted, single-writer project directory."""
import hashlib
import json
import os
from pathlib import Path
import queue
import shutil
import tempfile
import threading
import uuid

from . import dataset as ds, dataset_review as rev, near_duplicate_audit as nd
from .security import policy
from .security.canonical_bmp import validate_bmp, HEADER_SIZE

MAX_GALLERY = 100
MAX_GALLERY_BYTES = 500 * 1024**2
LABELS = {'positive', 'negative', 'skip'}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def gate():
    require(not policy.LIVE_NETWORK_ENABLED and not policy.WALLPAPER_ENABLED,
            'Deployment gates must remain disabled')


def split_gallery(source, inbox, group):
    """Copy bounded snapshots into fresh batch folders; never move originals."""
    gate()
    group = ds.identifier(group)
    source = ds.directory(source)
    inbox = ds.directory(inbox, create=True)
    files = []
    for p in source.iterdir():
        require(len(files) < MAX_GALLERY, 'Gallery exceeds 100 entries')
        require(p.suffix.lower() in ds.EXTENSIONS, 'Unexpected entry: ' + ascii(p.name))
        files.append(p)
    require(bool(files), 'Empty gallery')
    # Fresh IDs permit safe retries without overwriting existing batches.
    prefix = 'gui-' + uuid.uuid4().hex[:16]
    made, seen, total, batch_bytes, count = [], set(), 0, 0, 0
    try:
        for p in sorted(files, key=lambda x: x.name):
            blob = ds.read_regular(p, min(policy.LIMITS.max_image_bytes, MAX_GALLERY_BYTES-total))
            total += len(blob)
            digest = hashlib.sha256(blob).hexdigest()
            if digest in seen:
                continue
            seen.add(digest)
            if not made or count == ds.MAX_FILES or batch_bytes + len(blob) > ds.MAX_INPUT_TOTAL:
                dest = inbox / f'{prefix}-{len(made)+1:03d}'
                dest.mkdir(exist_ok=False)
                made.append(dest)
                count, batch_bytes = 0, 0
            # Retain original basename for provenance; never interpret as a path.
            with (made[-1] / p.name).open('xb') as f:
                f.write(blob)
            count += 1
            batch_bytes += len(blob)
    except BaseException:
        for dest in made:
            shutil.rmtree(dest)
        raise
    return made


def preview_ppm(blob, max_width=1050, max_height=600):
    """Generate bounded PPM from canonical pixels; no general-purpose decoder."""
    info = validate_bmp(blob)
    require(type(max_width) is int and type(max_height) is int and
            1 <= max_width <= 1200 and 1 <= max_height <= 800, 'Invalid preview bounds')
    w, h = info.width, info.height
    scale = min(1, max_width/w, max_height/h)
    tw, th = max(1, int(w*scale)), max(1, int(h*scale))
    out = bytearray(tw*th*3)
    xs = [3*(x*w//tw) for x in range(tw)]
    for y in range(th):
        base = HEADER_SIZE+(h-1-y*h//th)*info.stride
        dst = y*tw*3
        for x, off in enumerate(xs):
            i = base+off; j = dst+3*x
            out[j:j+3] = bytes((blob[i+2], blob[i+1], blob[i]))
    return f'P6\n{tw} {th}\n255\n'.encode('ascii') + out


def review_key(manifest):
    return hashlib.sha256(json.dumps(manifest, sort_keys=True, ensure_ascii=True).encode()).hexdigest()


def load_draft(folder, manifest):
    path = folder / 'labels-draft.json'
    if not path.exists():
        return {}
    value = json.loads(ds.read_regular(path, 8192).decode('utf-8'), object_pairs_hook=rev.unique_object)
    require(type(value) is dict and set(value) == {'review_key','labels'}, 'Invalid draft')
    require(value['review_key'] == review_key(manifest), 'Draft belongs to a different review snapshot')
    labels = value['labels']
    require(type(labels) is dict and all(k in {str(i) for i in range(1,len(manifest['records'])+1)} and isinstance(v,str) and v in LABELS for k,v in labels.items()), 'Invalid draft labels')
    return {int(k):v for k,v in labels.items()}


def save_draft(folder, manifest, labels):
    folder = ds.directory(folder)
    require(all(type(k) is int and 1 <= k <= len(manifest['records']) and isinstance(v,str) and v in LABELS for k,v in labels.items()), 'Invalid draft labels')
    path = folder / 'labels-draft.json'
    if path.exists():
        ds.read_regular(path, 8192)
    fd, name = tempfile.mkstemp(prefix='draft-', suffix='.tmp', dir=folder)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump({'review_key':review_key(manifest), 'labels':labels}, f, ensure_ascii=True)
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def screen(folder, manifest, parent):
    """Report exact duplicates and near candidates, including within this review."""
    report = rev.audit(parent)
    existing = nd.scan(parent) if report['images'] else []
    exact, near, current = {}, {}, []
    for i, row in enumerate(manifest['records'],1):
        blob = rev.verified_image(folder,row)
        rec = nd.Record(folder.name,row['source_filename'],'unlabelled',row['group'],row['bmp_sha256'],nd.perceptual_hash(blob))
        if row['source_sha256'] in report['sources'] or row['bmp_sha256'] in report['images']:
            exact[i] = 'Already in dataset (or already published)'
        for j, other, source in current:
            if rec.digest == other.digest or row['source_sha256'] == source:
                exact[i] = f'Exact duplicate of photo {j}'
        matches = []
        for other in existing:
            d = (rec.fingerprint ^ other.fingerprint).bit_count()
            if d <= nd.DEFAULT_DISTANCE:
                matches.append((other.batch, other.source, other.group, other.label, d))
        for j, other, _ in current:
            d = (rec.fingerprint ^ other.fingerprint).bit_count()
            if d <= nd.DEFAULT_DISTANCE:
                matches.append((folder.name, f'photo {j}', other.group, 'unlabelled', d))
                near.setdefault(j, []).append((folder.name, f'photo {i}', rec.group, 'unlabelled', d))
        if matches:
            near.setdefault(i, []).extend(matches)
        current.append((i,rec,row['source_sha256']))
    return report, exact, near


def publish(folder, manifest, parent, labels, accept_near=False):
    gate()
    require(review_key(rev.load_manifest(folder, ('unlabelled',))) == review_key(manifest), 'Review changed')
    _, exact, near = screen(folder,manifest,parent)
    require(all(type(i) is int and 1 <= i <= len(manifest['records']) and label in LABELS for i,label in labels.items()), 'Invalid selections')
    chosen = {i:label for i,label in labels.items() if label != 'skip' and i not in exact}
    require(bool(chosen), 'No new selected photographs to publish')
    for i,label in chosen.items():
        for batch, source, group, old_label, distance in near.get(i, []):
            if batch == folder.name and old_label == 'unlabelled':
                j = int(source.split()[-1])
                if j not in chosen:
                    continue
                old_label = chosen[j]
            require(group == manifest['group'], f'Photo {i}: cross-group near duplicate; skip or resolve provenance outside GUI')
            require(old_label == label, f'Photo {i}: conflicting near-duplicate labels; review first')
            require(accept_near, 'Same-group near duplicates require explicit confirmation')
    outputs = []
    for label in ('positive','negative'):
        items = sorted(i for i,v in chosen.items() if v == label)
        if items:
            output = 'gui-' + uuid.uuid4().hex[:20] + '-' + label[0]
            outputs.append(rev.commit(folder,parent,output,label,items))
    return outputs


def main():
    gate()
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox
    data = Path(__file__).resolve().parents[2] / 'data'
    inbox, reviews, parent = (ds.directory(data / p,create=True) for p in ('inbox','review','dataset/batches'))
    root = tk.Tk(); root.title('BlaugranaAI | Offline dataset labeller'); root.geometry('1150x850'); root.minsize(850,650)
    root.configure(bg='#101624')
    state = {'folder':None,'manifest':None,'labels':{},'index':1,'undo':[],'exact':{},'near':{},'busy':False}
    events = queue.Queue()
    bar = ttk.Frame(root,padding=10); bar.pack(fill='x')
    ttk.Label(bar,text='Review batch:').pack(side='left')
    selected = tk.StringVar(); combo = ttk.Combobox(bar,textvariable=selected,state='readonly',width=34); combo.pack(side='left',padx=5)
    stats = tk.StringVar(value='Loading dataset...'); ttk.Label(root,textvariable=stats,padding=6).pack(fill='x')
    picture = tk.Label(root,bg='#101624',fg='white',text='Select a review batch'); picture.pack(expand=True,fill='both',padx=8,pady=4)
    meta = tk.StringVar(); ttk.Label(root,textvariable=meta,padding=6,wraplength=1050).pack(fill='x')
    warning = tk.StringVar(); ttk.Label(root,textvariable=warning,padding=6,wraplength=1050).pack(fill='x')
    controls = ttk.Frame(root,padding=10); controls.pack(fill='x')
    status = tk.StringVar(value='Offline • 1 positive / 0 negative / S skip / arrows navigate / U undo'); ttk.Label(root,textvariable=status,padding=8,wraplength=1050).pack(fill='x')
    buttons = []
    def btn(frame,text,fn):
        b=ttk.Button(frame,text=text,command=fn); b.pack(side='left',padx=3); buttons.append(b); return b
    def fail(exc):
        status.set('Operation failed. Previously published batches are preserved.'); messagebox.showerror('BlaugranaAI',str(exc),parent=root)
    def busy(on):
        state['busy']=on
        for b in buttons: b.configure(state='disabled' if on else 'normal')
        combo.configure(state='disabled' if on else 'readonly')
    def task(fn,done):
        if state['busy']: return
        busy(True)
        def run():
            try: events.put(('done',done,fn()))
            except Exception as exc: events.put(('error',None,exc))
        threading.Thread(target=run,daemon=False).start()
    def poll():
        try:
            while True:
                kind,callback,value=events.get_nowait()
                if kind=='status': status.set(value); continue
                busy(False)
                try:
                    if kind=='error': fail(value)
                    else: callback(value)
                except Exception as exc: fail(exc)
        except queue.Empty: pass
        root.after(100,poll)
    def refresh():
        names=[]
        for folder in sorted(reviews.iterdir()):
            try:
                rev.load_manifest(folder,('unlabelled',)); names.append(folder.name)
            except (OSError,ValueError,TypeError): continue
        combo.configure(values=names)
        r=rev.audit(parent); stats.set(f"Dataset: {r['counts']['positive']} positive | {r['counts']['negative']} negative | {len(r['groups'])} groups")
        return names
    def show():
        m=state['manifest']; i=state['index']; folder=state['folder']
        if m is None: return
        row=m['records'][i-1]; blob=rev.verified_image(folder,row)
        image=tk.PhotoImage(data=preview_ppm(blob),format='PPM'); picture.configure(image=image,text=''); picture.image=image
        label='already labelled / duplicate' if i in state['exact'] else state['labels'].get(i,'unlabelled')
        meta.set(f"Photo {i}/{len(m['records'])} | {ascii(row['source_filename'])} | {row['width']} × {row['height']} | {label.upper()} | group: {m['group']} | {len(state['labels'])}/{len(m['records'])} draft choices")
        candidates=state['near'].get(i,[])
        msg=state['exact'].get(i,'')
        if candidates: msg += '  Near matches: '+ '; '.join(f'{b}/{ascii(s)} ({g}, {l}, {d}/144)' for b,s,g,l,d in candidates[:4])
        if len(candidates)>4: msg+=f' +{len(candidates)-4} more'
        warning.set(msg or 'No candidate duplicates flagged for this photo.')
    def open_batch(name):
        if state['busy'] or not name: return
        folder=reviews / ds.identifier(name); status.set('Verifying review and screening duplicates...')
        def load():
            m=rev.load_manifest(folder,('unlabelled',)); draft=load_draft(folder,m); _,exact,near=screen(folder,m,parent)
            return m,draft,exact,near
        def loaded(value):
            m,draft,exact,near=value; state.update(folder=folder,manifest=m,labels=draft,exact=exact,near=near,index=1,undo=[]); selected.set(name); show(); status.set('Ready. Drafts auto-save; Publish commits labels.')
        task(load,loaded)
    def select_event(_=None): open_batch(selected.get())
    combo.bind('<<ComboboxSelected>>',select_event)
    def choose(label):
        if state['busy'] or not state['manifest']: return
        i=state['index']
        if i in state['exact'] and label!='skip': status.set('Exact duplicate: skip this photograph.'); return
        try:
            old=state['labels'].copy(); state['labels'][i]=label
            try: save_draft(state['folder'],state['manifest'],state['labels'])
            except Exception: state['labels']=old; raise
            state['undo'].append((i,old)); navigate(1)
        except Exception as exc: fail(exc)
    def navigate(delta):
        if state['busy'] or not state['manifest']: return
        state['index']=max(1,min(len(state['manifest']['records']),state['index']+delta))
        try: show()
        except Exception as exc: fail(exc)
    def undo():
        if state['busy'] or not state['undo']: return
        i,old=state['undo'][-1]
        try:
            save_draft(state['folder'],state['manifest'],old); state['undo'].pop(); state.update(labels=old,index=i); show()
        except Exception as exc: fail(exc)
    def import_gallery():
        from tkinter import simpledialog
        path=filedialog.askdirectory(parent=root,title='Choose one match / photoshoot folder')
        if not path: return
        group=simpledialog.askstring('Provenance','Match / gallery ID (e.g. match-002). Reuse it for the same event.',parent=root)
        if group is None: return
        try: ds.identifier(group)
        except ValueError as exc: fail(exc); return
        status.set('Copying and sanitizing gallery. See terminal for worker results.')
        def work():
            batches=split_gallery(Path(path),inbox,group)
            for i,b in enumerate(batches,1):
                events.put(('status',None,f'Sanitizing batch {i}/{len(batches)}.'))
                rev.prepare(inbox,reviews,b.name,group)
            return [b.name for b in batches]
        def done(names): refresh(); open_batch(names[0])
        task(work,done)
    def commit_click():
        if state['busy'] or not state['manifest']: return
        m=state['manifest']; folder=state['folder']; labels=state['labels'].copy()
        if any(i not in labels and i not in state['exact'] for i in range(1,len(m['records'])+1)):
            messagebox.showwarning('Unlabelled photos','Label or skip each photo before publishing.',parent=root); return
        n=sum(v!='skip' and i not in state['exact'] for i,v in labels.items())
        if not n: status.set('No new labels to publish.'); return
        has_near=any(i in state['near'] and i not in state['exact'] and v!='skip' for i,v in labels.items())
        prompt=f'Publish {n} selected labels? Published labels cannot be undone here.'
        if has_near: prompt+='\nNear matches flagged. Continue only if you reviewed them. Cross-group and conflicting matches are blocked.'
        if not messagebox.askyesno('Publish',prompt,parent=root): return
        status.set('Verifying and publishing labels...')
        def done(outputs):
            refresh(); status.set(f'Published {len(outputs)} label batches.'); open_batch(folder.name)
        task(lambda:publish(folder,m,parent,labels,accept_near=has_near),done)
    def next_batch():
        names=list(combo['values']); name=selected.get()
        if name in names and names.index(name)+1<len(names): open_batch(names[names.index(name)+1])
    btn(bar,'Import gallery',import_gallery); btn(bar,'Next batch',next_batch)
    btn(controls,'Previous (←)',lambda:navigate(-1)); btn(controls,'Positive (1)',lambda:choose('positive')); btn(controls,'Negative (0)',lambda:choose('negative')); btn(controls,'Skip (S)',lambda:choose('skip')); btn(controls,'Next (→)',lambda:navigate(1)); btn(controls,'Undo (U)',undo); btn(controls,'Publish',commit_click)
    for key,fn in [('1',lambda:choose('positive')),('0',lambda:choose('negative')),('s',lambda:choose('skip')),('u',undo),('Left',lambda:navigate(-1)),('Right',lambda:navigate(1))]:
        root.bind('<KeyPress-'+key+'>',lambda event,f=fn: f() if event.widget!=combo else None)
    def close():
        if state['busy']: messagebox.showinfo('Working','Let the current bounded operation finish before closing.',parent=root)
        else: root.destroy()
    root.protocol('WM_DELETE_WINDOW',close); root.after(100,poll)
    try:
        names=refresh()
        if names: open_batch(names[0])
    except Exception as exc: fail(exc)
    root.mainloop()


if __name__ == '__main__':
    main()
