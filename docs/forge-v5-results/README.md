# Forge v5 result files

Which files are original bytes and which were rebuilt:

- `results-armB-test.json`, `results-armB-val.json`: REBUILT from printed output. The browser
  download of the zip hung and never landed, so these were made by parsing the JSON that the
  notebook's last cell printed with `cat` of the saved files, then writing it back with
  `json.dumps(indent=2)` and a trailing newline. The values are exactly what was printed.
  Arm C's files below are checked by SHA-256 against the Colab originals; arm B's are checked
  the same way if a "hash check" line appears under the arm B result in
  `docs/forge-v5-experiment.md`.
- Arm A: no result files exist (see `docs/forge-v5-experiment.md`).
