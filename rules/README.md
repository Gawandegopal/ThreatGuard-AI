# YARA rules

Place `*.yar` / `*.yara` files here and install the optional dependency:

```bash
pip install yara-python
```

Without yara-python (or without rules) the file scanner reports
`YARA: unavailable` honestly and continues with heuristic/signature checks.
`example.yar` only matches the standard EICAR **test string** used in the test
suite — it is not a malware detection rule set.
