# sigwatch

YARA-driven static scanner. Walks a file or directory, matches against a rule set, and dumps hits with SHA256, matched rule names, and tags.

```
python scanner.py C:\samples -r rules -o report.json
```

Includes a starter rule pack (`rules/generic.yar`) covering UPX packing, PowerShell download-cradle patterns, classic process-injection API combos, and hardcoded C2-style strings. Add more `.yar` files to the rules directory and they're picked up automatically.
