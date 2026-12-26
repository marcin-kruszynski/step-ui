import os
import shutil
import subprocess
import sys
import unittest

if not all(shutil.which(name) for name in ('bash', 'docker', 'python')):
    sys.exit(41)
if not subprocess.check_output(['docker','compose','version','--short']).lstrip(b'v').startswith(b'5.'):
    sys.exit(42)
for name in sys.argv[1:]:
    suite = unittest.defaultTestLoader.discover('tests', pattern='test_'+name+'.py')
    with open(os.devnull, 'w') as stream:
        result = unittest.TextTestRunner(stream=stream).run(suite)
    if not result.testsRun or not result.wasSuccessful() or result.skipped:
        sys.exit(43)
    print('PASS', name, result.testsRun, 'skip 0')
