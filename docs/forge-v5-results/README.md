# Forge v5 result files

Which files are original bytes and which were rebuilt:

- `results-armB-test.json`, `results-armB-val.json`: REBUILT from printed output. The browser
  download of the zip hung and never landed, so these were made by parsing the JSON that the
  notebook's last cell printed with `cat` of the saved files, then writing it back with
  `json.dumps(indent=2)` and a trailing newline. The values are exactly what was printed.
  The SHA-256 check against the Colab originals was not possible: the runtime disconnected before it
  could be run, so these stay REBUILT.
- Arm A: no result files exist (see `docs/forge-v5-experiment.md`).
- Arm C: no result files (the first attempt was cut off at step 153 of 231).
