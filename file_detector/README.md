# File detector

A copy of the scanner from [unopened-file-malware-detector](https://github.com/jemmienna/unopened-file-malware-detector) (commit 5fad9df). `scan.py` is the only file written for Cheztrap.

To update it, copy `analyzer.py`, `ml_check.py`, `rules.txt` and `known_hashes.txt` over from that project, then run `venv/bin/python tests/scan_test.py`. Make changes to the checks there, not here.

The machine-learning check is off, because the server doesn't have the packages it needs. No MalwareBazaar key is used, so nothing about a file is sent anywhere.
