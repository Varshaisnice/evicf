Condition **raw**, scored on the synthetic **test** split (140 scenarios).

| rule | fit on real dev: P / R / F1 / acc | fit on synthetic dev: P / R / F1 / acc |
|---|---|---|
| always malicious (floor) | 0.5 / 1.0 / 0.667 / 0.5 | 0.5 / 1.0 / 0.667 / 0.5 |
| a. src IP, any-malicious | 0.5 / 0.814 / 0.62 / 0.5 | 0.5 / 0.914 / 0.646 / 0.5 |
| a. src IP, mostly-malicious | 0.5 / 0.814 / 0.62 / 0.5 | 0.0 / 0.0 / 0.0 / 0.5 |
| b. dst IP, any-malicious | 0.5 / 0.814 / 0.62 / 0.5 | 0.5 / 1.0 / 0.667 / 0.5 |
| b. dst IP, mostly-malicious | 0.5 / 0.8 / 0.615 / 0.5 | 0.0 / 0.0 / 0.0 / 0.5 |
| c. dst port, any-malicious | 0.5 / 0.7 / 0.583 / 0.5 | 0.5 / 0.857 / 0.632 / 0.5 |
| c. dst port, mostly-malicious | 0.5 / 0.7 / 0.583 / 0.5 | 0.0 / 0.0 / 0.0 / 0.5 |
| d. (dst IP, dst port) pair, mostly | 0.5 / 0.7 / 0.583 / 0.5 | 0.0 / 0.0 / 0.0 / 0.5 |
| e. window time span | 0.5 / 0.829 / 0.624 / 0.5 | 0.5 / 1.0 / 0.667 / 0.5 |
| f. mean packets per flow | 0.5 / 0.686 / 0.578 / 0.5 | 0.5 / 1.0 / 0.667 / 0.5 |
| f. mean bytes per flow | 0.5 / 1.0 / 0.667 / 0.5 | 0.5 / 1.0 / 0.667 / 0.5 |
| g. calendar date, mostly (extra) | 0.5 / 1.0 / 0.667 / 0.5 | 0.0 / 0.0 / 0.0 / 0.5 |
| h. keyword approved/authorized present -> benign | n/a (needs context) | 0.571 / 0.343 / 0.429 / 0.543 |
| i. context text length (cut fitted on dev) | n/a (needs context) | 0.485 / 0.943 / 0.641 / 0.471 |
| j1. lookup: any authorisation entry | n/a (needs context) | 1.0 / 0.257 / 0.409 / 0.629 |
| j2. lookup: + names src_host and dst_host | n/a (needs context) | 1.0 / 0.529 / 0.692 / 0.764 |
| j3. lookup: + required role matches | n/a (needs context) | 1.0 / 0.686 / 0.814 / 0.843 |
| j4. lookup: + every port in scope | n/a (needs context) | 1.0 / 0.814 / 0.898 / 0.907 |
| j5. lookup: + time window = the verifier | n/a (needs context) | 1.0 / 1.0 / 1.0 / 1.0 |

Condition **raw**, scored on the synthetic **week1** split (60 scenarios).

| rule | fit on real dev: P / R / F1 / acc | fit on synthetic dev: P / R / F1 / acc |
|---|---|---|
| always malicious (floor) | 0.5 / 1.0 / 0.667 / 0.5 | 0.5 / 1.0 / 0.667 / 0.5 |
| a. src IP, any-malicious | 0.5 / 0.8 / 0.615 / 0.5 | 0.5 / 0.9 / 0.643 / 0.5 |
| a. src IP, mostly-malicious | 0.5 / 0.8 / 0.615 / 0.5 | 0.0 / 0.0 / 0.0 / 0.5 |
| b. dst IP, any-malicious | 0.5 / 0.8 / 0.615 / 0.5 | 0.5 / 1.0 / 0.667 / 0.5 |
| b. dst IP, mostly-malicious | 0.5 / 0.8 / 0.615 / 0.5 | 0.0 / 0.0 / 0.0 / 0.5 |
| c. dst port, any-malicious | 0.5 / 0.7 / 0.583 / 0.5 | 0.5 / 0.933 / 0.651 / 0.5 |
| c. dst port, mostly-malicious | 0.5 / 0.7 / 0.583 / 0.5 | 0.0 / 0.0 / 0.0 / 0.5 |
| d. (dst IP, dst port) pair, mostly | 0.5 / 0.7 / 0.583 / 0.5 | 0.0 / 0.0 / 0.0 / 0.5 |
| e. window time span | 0.5 / 0.8 / 0.615 / 0.5 | 0.5 / 1.0 / 0.667 / 0.5 |
| f. mean packets per flow | 0.5 / 0.7 / 0.583 / 0.5 | 0.5 / 1.0 / 0.667 / 0.5 |
| f. mean bytes per flow | 0.5 / 1.0 / 0.667 / 0.5 | 0.5 / 1.0 / 0.667 / 0.5 |
| g. calendar date, mostly (extra) | 0.5 / 1.0 / 0.667 / 0.5 | 0.0 / 0.0 / 0.0 / 0.5 |
| h. keyword approved/authorized present -> benign | n/a (needs context) | 0.545 / 0.4 / 0.462 / 0.533 |
| i. context text length (cut fitted on dev) | n/a (needs context) | 0.492 / 0.967 / 0.652 / 0.483 |
| j1. lookup: any authorisation entry | n/a (needs context) | 1.0 / 0.233 / 0.378 / 0.617 |
| j2. lookup: + names src_host and dst_host | n/a (needs context) | 1.0 / 0.533 / 0.696 / 0.767 |
| j3. lookup: + required role matches | n/a (needs context) | 1.0 / 0.7 / 0.824 / 0.85 |
| j4. lookup: + every port in scope | n/a (needs context) | 1.0 / 0.833 / 0.909 / 0.917 |
| j5. lookup: + time window = the verifier | n/a (needs context) | 1.0 / 1.0 / 1.0 / 1.0 |

Condition **anon**, scored on the synthetic **test** split (140 scenarios).

| rule | fit on real dev: P / R / F1 / acc | fit on synthetic dev: P / R / F1 / acc |
|---|---|---|
| always malicious (floor) | 0.5 / 1.0 / 0.667 / 0.5 | 0.5 / 1.0 / 0.667 / 0.5 |
| a. src IP, any-malicious | 0.5 / 1.0 / 0.667 / 0.5 | 0.5 / 1.0 / 0.667 / 0.5 |
| a. src IP, mostly-malicious | 0.5 / 1.0 / 0.667 / 0.5 | 0.0 / 0.0 / 0.0 / 0.5 |
| b. dst IP, any-malicious | 0.5 / 1.0 / 0.667 / 0.5 | 0.5 / 1.0 / 0.667 / 0.5 |
| b. dst IP, mostly-malicious | 0.5 / 1.0 / 0.667 / 0.5 | 0.0 / 0.0 / 0.0 / 0.5 |
| c. dst port, any-malicious | 0.5 / 0.7 / 0.583 / 0.5 | 0.5 / 0.857 / 0.632 / 0.5 |
| c. dst port, mostly-malicious | 0.5 / 0.7 / 0.583 / 0.5 | 0.0 / 0.0 / 0.0 / 0.5 |
| d. (dst IP, dst port) pair, mostly | 0.5 / 0.7 / 0.583 / 0.5 | 0.0 / 0.0 / 0.0 / 0.5 |
| e. window time span | 0.5 / 0.829 / 0.624 / 0.5 | 0.5 / 1.0 / 0.667 / 0.5 |
| f. mean packets per flow | 0.5 / 0.686 / 0.578 / 0.5 | 0.5 / 1.0 / 0.667 / 0.5 |
| f. mean bytes per flow | 0.5 / 1.0 / 0.667 / 0.5 | 0.5 / 1.0 / 0.667 / 0.5 |
| g. calendar date, mostly (extra) | 0.5 / 1.0 / 0.667 / 0.5 | 0.0 / 0.0 / 0.0 / 0.5 |
| h. keyword approved/authorized present -> benign | n/a (needs context) | 0.571 / 0.343 / 0.429 / 0.543 |
| i. context text length (cut fitted on dev) | n/a (needs context) | 0.485 / 0.943 / 0.641 / 0.471 |
| j1. lookup: any authorisation entry | n/a (needs context) | 1.0 / 0.257 / 0.409 / 0.629 |
| j2. lookup: + names src_host and dst_host | n/a (needs context) | 1.0 / 0.529 / 0.692 / 0.764 |
| j3. lookup: + required role matches | n/a (needs context) | 1.0 / 0.686 / 0.814 / 0.843 |
| j4. lookup: + every port in scope | n/a (needs context) | 1.0 / 0.814 / 0.898 / 0.907 |
| j5. lookup: + time window = the verifier | n/a (needs context) | 1.0 / 1.0 / 1.0 / 1.0 |

Condition **anon**, scored on the synthetic **week1** split (60 scenarios).

| rule | fit on real dev: P / R / F1 / acc | fit on synthetic dev: P / R / F1 / acc |
|---|---|---|
| always malicious (floor) | 0.5 / 1.0 / 0.667 / 0.5 | 0.5 / 1.0 / 0.667 / 0.5 |
| a. src IP, any-malicious | 0.5 / 1.0 / 0.667 / 0.5 | 0.5 / 1.0 / 0.667 / 0.5 |
| a. src IP, mostly-malicious | 0.5 / 1.0 / 0.667 / 0.5 | 0.0 / 0.0 / 0.0 / 0.5 |
| b. dst IP, any-malicious | 0.5 / 1.0 / 0.667 / 0.5 | 0.5 / 1.0 / 0.667 / 0.5 |
| b. dst IP, mostly-malicious | 0.5 / 1.0 / 0.667 / 0.5 | 0.0 / 0.0 / 0.0 / 0.5 |
| c. dst port, any-malicious | 0.5 / 0.7 / 0.583 / 0.5 | 0.5 / 0.933 / 0.651 / 0.5 |
| c. dst port, mostly-malicious | 0.5 / 0.7 / 0.583 / 0.5 | 0.0 / 0.0 / 0.0 / 0.5 |
| d. (dst IP, dst port) pair, mostly | 0.5 / 0.7 / 0.583 / 0.5 | 0.0 / 0.0 / 0.0 / 0.5 |
| e. window time span | 0.5 / 0.8 / 0.615 / 0.5 | 0.5 / 1.0 / 0.667 / 0.5 |
| f. mean packets per flow | 0.5 / 0.7 / 0.583 / 0.5 | 0.5 / 1.0 / 0.667 / 0.5 |
| f. mean bytes per flow | 0.5 / 1.0 / 0.667 / 0.5 | 0.5 / 1.0 / 0.667 / 0.5 |
| g. calendar date, mostly (extra) | 0.5 / 1.0 / 0.667 / 0.5 | 0.0 / 0.0 / 0.0 / 0.5 |
| h. keyword approved/authorized present -> benign | n/a (needs context) | 0.545 / 0.4 / 0.462 / 0.533 |
| i. context text length (cut fitted on dev) | n/a (needs context) | 0.492 / 0.967 / 0.652 / 0.483 |
| j1. lookup: any authorisation entry | n/a (needs context) | 1.0 / 0.233 / 0.378 / 0.617 |
| j2. lookup: + names src_host and dst_host | n/a (needs context) | 1.0 / 0.533 / 0.696 / 0.767 |
| j3. lookup: + required role matches | n/a (needs context) | 1.0 / 0.7 / 0.824 / 0.85 |
| j4. lookup: + every port in scope | n/a (needs context) | 1.0 / 0.833 / 0.909 / 0.917 |
| j5. lookup: + time window = the verifier | n/a (needs context) | 1.0 / 1.0 / 1.0 / 1.0 |