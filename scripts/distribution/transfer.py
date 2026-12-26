"""The transfer digest comes from a different channel (job output or local coordinator)."""
import os
from pathlib import Path
import shutil
import sys
import tempfile
from kit import products,check_install,read,save,tree,run,rev,require,INSTALLERS
from proof import digest


def issuer_result(arch):
    return dict(tree=tree,revision=rev,platform=arch,manifest=read(Path('scripts/issuer.json'))[arch]['manifest'],
                keys=14,pfx=14,acme=2,status='pass')


def inventory(root,arch,status):
    proof=root/'issuer-proof.json'
    require(proof.is_file() and not proof.is_symlink() and read(proof)==issuer_result(arch),'issuer evidence')
    expected={'issuer-proof.json','db.json','dependencies.json','findings.tsv','scan-proof.json'}
    expected.update(p+s for p in products for s in ('.tar','.build.json','.cdx.json','.scan.json','.provenance.json'))
    require(root.is_dir() and not root.is_symlink(),'input directory')
    require({p.name for p in root.iterdir()}-{'transfer'}==expected|{folder for folder,_,_ in INSTALLERS},'unexpected input paths')
    for f in root.rglob('*'):
        require(not f.is_symlink() and (f.is_dir() or (f.is_file() and f.stat().st_nlink==1)),'unsafe input type')
    records={p:read(root/(p+'.provenance.json')) for p in products}
    for p,r in records.items():
        require((r['arch'],r['product'],r['tree'],r['revision'])==(arch,p,tree,rev),'mixed transfer '+p)
        require(r['run']==run and r['labels']['io.step-ui.run']==run,'mixed run '+p)
    check_install(root,arch,records)
    return dict(status=status,tree=tree,revision=rev,run=run,platform=arch,
                files={str(f.relative_to(root)):digest(f) for f in root.rglob('*') if f.is_file() and f!=root/'transfer'})


def verify(root,arch,status,anchor):
    file=root/'transfer'
    require(not file.is_symlink() and file.is_file() and digest(file)==anchor,'independent transfer digest')
    require(read(file)['status']==status,'incomplete platform handoff')
    require(read(file)==inventory(root,arch,status),'transfer contents')


def cross_run(root,arch,status,anchor,other):
    control=read(other)
    original=read(root/'ui.provenance.json')
    require(all(control[k]==original[k] for k in ('arch','product','tree','revision','footer'))
            and control['run']!=run and control['labels']['io.step-ui.run']==control['run']
            and control['config']!=original['config'],'invalid second build')
    verify(root,arch,status,anchor)
    with tempfile.TemporaryDirectory() as tmp:
        folder=Path(tmp)/'copy'
        shutil.copytree(root,folder)
        shutil.copyfile(other,folder/'ui.provenance.json')
        try:
            verify(folder,arch,status,anchor)
        except ValueError as exc:
            require(str(exc)=='mixed run ui','unexpected cross-run refusal')
            print('Rejected mixed run ui',arch,run,control['run'],control['config'])
            return
        raise RuntimeError('mixed builds accepted')


def negative(root,arch,status,anchor):
    def reject(expected):
        try:
            verify(folder,arch,status,anchor)
        except ValueError as exc:
            require(str(exc).startswith(expected),'unexpected negative result')
            print('Rejected',expected)
            return
        raise RuntimeError('invalid handoff accepted')
    with tempfile.TemporaryDirectory() as tmp:
        folder=Path(tmp)/'input'
        shutil.copytree(root,folder)
        proof=folder/'issuer-proof.json'
        proof.unlink()
        reject('issuer evidence')
        save(proof,issuer_result(arch)|dict(status='failed'))
        reject('issuer evidence')
        shutil.copyfile(root/proof.name,proof)
        extra=folder/'install/extra'
        extra.touch()
        reject('extra installer file')
        extra.unlink()
        extra.symlink_to('VERSION')
        reject('unsafe input type')
        extra.unlink()
        setup=folder/'install/setup.sh'
        content=setup.read_bytes()
        setup.write_bytes(content+b'\n')
        reject('installer mismatch')
        setup.write_bytes(content)
        other='arm64' if arch=='amd64' else 'amd64'
        proof=folder/'ui.provenance.json'
        shutil.copyfile(root.parent/other/proof.name,proof)
        reject('mixed transfer')
        shutil.copyfile(root/proof.name,proof)
        shutil.copyfile(root/'previous.build.json',folder/'ui.build.json')
        reject('transfer contents')
        save(folder/'transfer',inventory(folder,arch,status))
        reject('independent transfer digest')


if __name__=='__main__':
    command,path,arch,status,*args=sys.argv[1:]
    root=Path(path)
    if command=='seal':
        if status=='pending':
            require(not (root/'transfer').exists(),'existing handoff')
        else:
            require(status in ('pass','blocked') and len(args)==1,'missing pending digest')
            verify(root,arch,'pending',args[0])
        record=inventory(root,arch,status)
        if status!='pending':
            require(record|dict(status='pending')==read(root/'transfer'),'changed pending handoff')
        save(root/'transfer.new',record)
        (root/'transfer.new').replace(root/'transfer')
        print(digest(root/'transfer'))
    elif command=='verify':
        verify(root,arch,status,*args)
    elif command=='cross-run':
        cross_run(root,arch,status,args[0],Path(args[1]))
    elif command=='negative':
        negative(root,arch,status,*args)
    else:
        sys.exit(2)
