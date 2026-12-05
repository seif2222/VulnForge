# Forge v5 result files

`results-armB-test.json` and `results-armB-val.json` are the metrics files the arm B eval wrote
in the Colab runtime. The browser download of the zip did not land (the cloud browser's download
hung), so these two files were rebuilt by parsing the JSON that the notebook's last cell printed
with `cat` of the saved files. The values are exactly what was printed. They are not the original
file bytes.

Arm A's JSON files do not exist (see `docs/forge-v5-experiment.md`).
