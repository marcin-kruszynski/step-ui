from collections import Counter
import datetime
from pathlib import Path
import re
import sys
from kit import read, require, products, save, run, tree, rev
from proof import digest, build_proof

deps=['backend/go.mod','backend/go.sum','frontend/package.json','frontend/package-lock.json']


def evidence(root,db,scanner):
    require(all(re.fullmatch('[a-f0-9]{64}',s) for s in (db,scanner)),'database or scanner digest')
    files=['db.json','dependencies.json']+[p+ext for p in products for ext in ('.scan.json','.cdx.json','.provenance.json')]
    reports={f:digest(root/f) for f in files}
    counts={}
    for f in ['dependencies.json']+[p+'.scan.json' for p in products]:
        result=read(root/f)
        require(result['Trivy']['Version']=='0.69.3' and result['SchemaVersion']==2,'Trivy version')
        # Trivy omits the array on zero findings. Bind the successful --scanners vuln
        # invocation, per-target counts and raw bytes before handing off any reports.
        counts[f]=[(item['Target'],len(item.get('Vulnerabilities',[]))) for item in result.get('Results',[])]
    return dict(db=db,scanner=scanner,inputs={f:digest(Path(f)) for f in [*deps,'scripts/distribution/scan',
                'scripts/distribution/tools.lock']},reports=reports,run=run,tree=tree,revision=rev,
                arch=read(root/'ui.provenance.json')['arch'],counts={k:list(map(list,v)) for k,v in counts.items()})


def debian_version(pkg):
    # Trivy reports Debian's [epoch:]upstream[-revision] in separate fields.
    epoch=pkg.get('Epoch',0)
    release=pkg.get('Release','')
    version=pkg['Version']
    require(type(epoch) is int and epoch>=0 and isinstance(release,str)
            and isinstance(version,str) and version,'Debian package version')
    return (str(epoch)+':' if epoch else '')+version+('-'+release if release else '')


def covered(results,expected):
    packages={(pkg['Name'].split(':')[0],debian_version(pkg))
              for r in results if r['Class']=='os-pkgs' and r['Type']=='debian'
              for pkg in r.get('Packages',[])}
    wolfi={(pkg['Name'],pkg['Version']) for r in results
           if r['Class']=='os-pkgs' and r['Type']=='wolfi' for pkg in r.get('Packages',[])}
    return bool(expected) and (set(expected.items())<=packages or set(expected.items())<=wolfi)


mains={
    ('ui','app/main'):'step-ca-webui',
    ('previous','app/main'):'step-ca-webui',
}


def check_modules(product,binary,packages):
    main=mains.get((product,binary))
    modules={}
    for pkg in packages:
        name=pkg['Name']
        version=pkg.get('Version')
        require(name and name not in modules,binary+' invalid module '+str(name))
        require((name==main and 'Version' not in pkg) or
                (isinstance(version,str) and version.strip()),binary+' missing version '+name)
        modules[name]=version
    expected={'golang.org/x/net':'v0.65.0',
              'github.com/go-jose/go-jose/v4':'v4.1.8' if binary=='app/main' else 'v4.1.9'}
    for name,value in expected.items():
        require(modules.get(name)==value,binary+' unexpected dependency '+name)
    return expected


def check_source(root,p,info):
    require((info['product'],info['tree'],info['revision'],info['run'])==(p,tree,rev,run)
            and info['labels']['io.step-ui.tree']==tree,p+' source identity')
    if p in ('ui','previous'):
        require(re.fullmatch('[a-f0-9]{40}',rev) and
                info['labels']['org.opencontainers.image.revision']==rev,p+' source revision')
    # Recheck the build inputs.
    verified=info.copy()
    build_proof(root,p,info['arch'],verified)
    require(verified==info,p+' build provenance')


def db_time(value):
    # Python 3.10 accepts exactly six fractional digits. Trivy writes Go RFC3339Nano.
    match=re.fullmatch(r'([0-9T:-]+)(?:\.([0-9]{1,9}))?(Z|[+-]\d\d:\d\d)',value)
    require(match,'invalid database timestamp')
    stamp,fraction,zone=match.groups()
    return datetime.datetime.fromisoformat(stamp+'.'+(fraction or '').ljust(6,'0')[:6]+zone.replace('Z','+00:00'))


def evaluate(root):
    stamp=read(root/'scan-proof.json')
    require(stamp==evidence(root,stamp['db'],stamp['scanner']),'scan evidence')
    db=read(root/'db.json')
    print('Trivy 0.69.3',db,stamp['db'])
    now=datetime.datetime.now(datetime.timezone.utc)
    def date(key):
        return db_time(db[key])
    require(db['Version']==2 and date('UpdatedAt')<=now<date('NextUpdate') and
            now-date('UpdatedAt')<datetime.timedelta(hours=48),'stale DB')
    blockers=[]
    findings=['product\ttarget\tpackage\tinstalled\tid\tseverity\tstatus\tfixed']
    for p in (*products,'dependencies'):
        result=read(root/('dependencies.json' if p=='dependencies' else p+'.scan.json'))
        results=result.get('Results',[])
        targets={r['Target'] for r in results if r.get('Packages')}
        counts=Counter()
        for r in results:
            for v in r.get('Vulnerabilities',[]):
                counts[v['Severity']]+=1
                findings.append('\t'.join([p,Path(r['Target']).name,v['PkgName'],v['InstalledVersion'],
                    v['VulnerabilityID'],v['Severity'],v.get('Status','unknown'),v.get('FixedVersion') or 'unresolved']))
        print(p,sorted(targets),dict(counts))
        if not targets or set(counts)-{'MEDIUM','LOW'}:
            blockers.append(p)
        if p=='dependencies':
            require({'go.mod','package-lock.json'}<=targets,'Go/npm inventory')
            continue
        info=read(root/(p+'.provenance.json'))
        require(result['Metadata']['ImageID']==info['config'],p+' scan subject')
        sbom=read(root/(p+'.cdx.json'))
        require(any(x['name']=='aquasecurity:trivy:ImageID' and x['value']==info['config']
                    for x in sbom['metadata']['component']['properties']),p+' SBOM subject')
        inventory={c.get('purl') for c in sbom.get('components',[])}
        packages=[x for r in results for x in r.get('Packages',[])]
        if not packages or any(not x.get('Identifier',{}).get('PURL') or
                x['Identifier']['PURL'] not in inventory for x in packages):
            blockers.append(p+' incomplete SBOM')
        check_source(root,p,info)
        for item in results:
            binary=item['Target']
            if binary in ('usr/local/bin/step','app/main'):
                packages=item.get('Packages',[])
                required=check_modules(p,binary,packages)
                print('Verified modules',p,binary,required)
                if required:
                    for name in required:
                        broken=[dict(pkg) for pkg in packages]
                        next(x for x in broken if x['Name']==name).pop('Version')
                        try:
                            check_modules(p,binary,broken)
                        except ValueError as exc:
                            require(str(exc)==binary+' missing version '+name,'unexpected module refusal')
                            print('Rejected',exc)
                        else:
                            raise RuntimeError('missing dependency version accepted')
        if p in ('ui','previous'):
            if not {'usr/local/bin/step','app/main'}<=targets:
                blockers.append(p+' missing Go binary')
            if not covered(results,info['packages']):
                blockers.append(p+' uncovered runtime')
    return blockers,'\n'.join(findings)+'\n'


if __name__=='__main__':
    require(db_time('2026-01-02T03:04:05.123456789Z')==
            datetime.datetime(2026,1,2,3,4,5,123456,tzinfo=datetime.timezone.utc),'timestamp precision')
    root=Path(sys.argv[1])
    if len(sys.argv)==4:
        save(root/'scan-proof.json',evidence(root,*sys.argv[2:]))
    blockers,report=evaluate(root)
    if len(sys.argv)==4:
        (root/'findings.tsv').write_text(report)
        packages=read(root/'ui.provenance.json')['packages']
        results=read(root/'ui.scan.json')['Results']
        wrong=packages|{'glibc-2.44':packages['glibc-2.44']+'-wrong'}
        require(not covered(results,wrong),'wrong runtime version accepted')
        require(debian_version(dict(Epoch=1,Version='2.3',Release='4'))=='1:2.3-4','epoch')
        print('Rejected mismatched runtime version')
    else:
        require((root/'findings.tsv').read_text()==report,'findings mismatch')
        print('Blockers',blockers)
        if blockers:
            sys.exit(3)
