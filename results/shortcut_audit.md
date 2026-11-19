**Condition: with_attacker_stratum** (fit on dev, scored on test)

| rule | raw P | raw R | raw F1 | raw FPR | anon P | anon R | anon F1 | anon FPR |
|---|---|---|---|---|---|---|---|---|
| always malicious (floor) | 0.497 | 1.0 | 0.664 | 1.0 | 0.497 | 1.0 | 0.664 | 1.0 |
| a. src IP, any-malicious | 0.832 | 1.0 | 0.908 | 0.2 | 0.497 | 1.0 | 0.664 | 1.0 |
| a. src IP, mostly-malicious | 0.832 | 1.0 | 0.908 | 0.2 | 0.497 | 1.0 | 0.664 | 1.0 |
| b. dst IP, any-malicious | 0.709 | 1.0 | 0.83 | 0.406 | 0.497 | 1.0 | 0.664 | 1.0 |
| b. dst IP, mostly-malicious | 0.987 | 0.908 | 0.946 | 0.011 | 0.497 | 1.0 | 0.664 | 1.0 |
| c. dst port, any-malicious | 0.882 | 0.861 | 0.871 | 0.114 | 0.882 | 0.861 | 0.871 | 0.114 |
| c. dst port, mostly-malicious | 0.881 | 0.855 | 0.868 | 0.114 | 0.881 | 0.855 | 0.868 | 0.114 |
| d. (dst IP, dst port) pair, mostly | 0.98 | 0.861 | 0.917 | 0.017 | 0.925 | 0.855 | 0.889 | 0.069 |
| e. window time span | 0.682 | 0.867 | 0.763 | 0.4 | 0.682 | 0.867 | 0.763 | 0.4 |
| f. mean packets per flow | 0.78 | 0.74 | 0.76 | 0.206 | 0.78 | 0.74 | 0.76 | 0.206 |
| f. mean bytes per flow | 0.5 | 0.994 | 0.665 | 0.983 | 0.5 | 0.994 | 0.665 | 0.983 |
| g. calendar date, mostly (extra) | 0.497 | 1.0 | 0.664 | 1.0 | 0.497 | 1.0 | 0.664 | 1.0 |

**Condition: without_attacker_stratum** (fit on dev, scored on test)

| rule | raw P | raw R | raw F1 | raw FPR | anon P | anon R | anon F1 | anon FPR |
|---|---|---|---|---|---|---|---|---|
| always malicious (floor) | 0.553 | 1.0 | 0.712 | 1.0 | 0.553 | 1.0 | 0.712 | 1.0 |
| a. src IP, any-malicious | 1.0 | 1.0 | 1.0 | 0.0 | 0.553 | 1.0 | 0.712 | 1.0 |
| a. src IP, mostly-malicious | 1.0 | 1.0 | 1.0 | 0.0 | 0.553 | 1.0 | 0.712 | 1.0 |
| b. dst IP, any-malicious | 0.718 | 1.0 | 0.836 | 0.486 | 0.553 | 1.0 | 0.712 | 1.0 |
| b. dst IP, mostly-malicious | 1.0 | 0.908 | 0.952 | 0.0 | 0.553 | 1.0 | 0.712 | 1.0 |
| c. dst port, any-malicious | 0.925 | 0.861 | 0.892 | 0.086 | 0.925 | 0.861 | 0.892 | 0.086 |
| c. dst port, mostly-malicious | 0.925 | 0.861 | 0.892 | 0.086 | 0.925 | 0.861 | 0.892 | 0.086 |
| d. (dst IP, dst port) pair, mostly | 0.987 | 0.861 | 0.92 | 0.014 | 0.968 | 0.861 | 0.911 | 0.036 |
| e. window time span | 0.789 | 0.867 | 0.826 | 0.286 | 0.789 | 0.867 | 0.826 | 0.286 |
| f. mean packets per flow | 0.785 | 0.74 | 0.762 | 0.25 | 0.785 | 0.74 | 0.762 | 0.25 |
| f. mean bytes per flow | 0.557 | 0.994 | 0.714 | 0.979 | 0.557 | 0.994 | 0.714 | 0.979 |
| g. calendar date, mostly (extra) | 0.553 | 1.0 | 0.712 | 1.0 | 0.553 | 1.0 | 0.712 | 1.0 |
