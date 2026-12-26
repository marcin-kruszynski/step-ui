from pathlib import Path
import json
import shutil
import sys


def registry(root):
    packages = json.loads((root/'frontend/package-lock.json').read_text())['packages']
    for entry in packages.values():
        if 'resolved' in entry and not entry['resolved'].startswith('https://registry.npmjs.org/'):
            raise ValueError('unexpected npm source')


def stage(root, target, rel):
    src = root/rel
    if not src.is_file() or src.resolve(strict=True) != src:
        raise ValueError('unsafe CI input')
    dst = target/rel
    if dst.resolve() != dst or (dst.exists() and not dst.is_file()):
        raise ValueError('unsafe CI destination')
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, dst)


if __name__ == '__main__':
    target = Path(sys.argv[1])
    registry(target)
    link = target.parent/'outside-link'
    link.symlink_to(target.parent/'outside')
    (target.parent/'outside').touch()
    try:
        stage(target.parent, target, link.name)
    except ValueError:
        print('PASS symlink rejected')
    else:
        sys.exit('accepted symlink')
    for rel in sys.argv[2:]:
        stage(Path.cwd(), target, rel)
