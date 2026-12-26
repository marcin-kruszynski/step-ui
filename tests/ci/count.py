"""Consume test output in memory and emit only counts and required coverage."""
import json
import re
import sys

suite = sys.argv[1]
if suite == 'server':
    passed = set()
    for line in sys.stdin:
        event = json.loads(line)
        if 'Test' in event:
            if event['Action'] in ('skip', 'fail'):
                sys.exit('Go test skipped or failed')
            if event['Action'] == 'pass':
                passed.add((event['Package'], event['Test']))
    required = {'TestPFXBundleContainsOnlyTheProtectedKey', 'TestDownloadBundleKeyTypes'}
    required.update('TestDownloadBundleKeyTypes/'+k for k in
                    'ec-p256 ec-p384 rsa-2048 rsa-3072 ml-dsa-44 ml-dsa-65 ml-dsa-87'.split())
    if not required <= {test for pkg, test in passed if pkg.endswith('/internal/step')}:
        sys.exit('Missing required Step CLI cases')
    for name in ('TestProgressionAndRenewal','TestTerminalDownloadExpiryAndCapacity','TestSuppliedCopyCommitment','TestRenewalDefaultSuccessAndPublicFailure','TestExpiredManagedRestart','TestIntermediateExpiryBlocksActiveAndHealth','TestPersistentSigningReservation','TestWorkingCopyCommitment', 'TestDelayedSQLiteWriter', 'TestSourceCommitment', 'TestDoctorPilot', 'TestDoctorWAL', 'TestInterruptedInstall', 'TestOIDCCallbackLifecycle', 'TestOIDCRotationAndConcurrentRequests',
                 'TestOperationConcurrentReplay', 'TestRecoveryJournalSerialConflict',
                 'TestAuthorityFailureAndStatus', 'TestVerifiedExport', 'TestRedirectAndReadiness',
                 'TestRefusedFirstSwitchResumesAfterInterruption', 'TestUnresolvedReservationStopsRefusedSwitch',
                 'TestRefusalMarkerWithoutSpentConsentStops', 'TestStartResumesRefusedSwitch',
                 'TestConfirmedPublicationClearsRefusalMarker'):
        if name not in {test for _, test in passed}:
            sys.exit('Missing required '+name)
        print('PASS', name)
    print('PASS rehashed export omissions', sum(name.startswith('TestVerifiedExport/removed-') for _, name in passed))
    print('PASS Go including subtests', len(passed), 'skip 0, protected PFX and 7 key types including ML-DSA 44/65/87')
elif suite == 'panel':
    counts = dict(re.findall(r'^# (tests|pass|skipped) (\d+)$', sys.stdin.read(), re.M))
    if counts.get('skipped') != '0' or int(counts['tests']) <= 0 or counts['pass'] != counts['tests']:
        sys.exit('Node coverage failure')
    print('PASS Node', counts['tests'], 'skip 0')
else:
    expected = {'config': {'compose'},
                'installers': {'launcher', 'wizard', 'transfer', 'preflight', 'release'}}.get(suite, set())
    seen = set()
    for line in sys.stdin:
        found = re.fullmatch(r'PASS (compose|launcher|wizard|transfer|preflight|release) ([1-9]\d*) skip 0\n', line)
        if found:
            seen.add(found.group(1))
            print(line.strip())
    missing = expected - seen
    if missing:
        sys.exit('Missing required suite ' + ' '.join(sorted(missing)))
