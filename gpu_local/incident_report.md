# Incident Report
## Summary
Based on the analysis of the cleaned flows using the trained RandomForest
model, the following key findings were identified:
- **Total Flows Scored:** 174,733
- **Flows Flagged as Attack:** 173,410
- **Model Agreement with Dataset Labels:** 99.64%
The detected threats include DoS attacks, bruteforce attacks, Mirai DDoS
attacks, and information gathering activities. The high confidence levels
in the model's detections indicate a reliable threat detection mechanism.

## Incident Cards
### DoS Attack
- **WHO:** 192.168.1.70
- **WHOM:** 192.168.1.90
- **WHEN:** 1970-01-01 04:08:55 to 1970-01-03 06:19:04
- **WHAT Method:** DoS ACK, DoS CWR
- **Evidence:** 96,979 flows detected, 4 distinct destination ports, mean
  confidence score of 0.998
- **Explanation:** This attack aims to overwhelm the target system with a
  flood of traffic, making it unavailable to legitimate users. The high
  confidence score of 0.998 strongly indicates a genuine DoS attack.

### Bruteforce Attack
- **WHO:** 192.168.1.70
- **WHOM:** 192.168.1.90
- **WHEN:** 1970-01-01 07:58:35 to 1970-01-02 10:40:33
- **WHAT Method:** Bruteforce DNS, Bruteforce FTP, Bruteforce HTTP,
  Bruteforce SSH
- **Evidence:** 21,980 flows detected, 5 distinct destination ports, mean
  confidence score of 0.999
- **Explanation:** This attack involves repeatedly trying different
  passwords or passphrases to gain unauthorized access to a system. The high
  confidence score of 0.999 suggests this is a real threat, likely targeting
  common services like DNS, FTP, HTTP, and SSH.

### Mirai DDoS Attack
- **WHO:** 192.168.1.244, 192.168.1.177, 192.168.1.59
- **WHOM:** 192.168.1.59, 192.168.1.42, 192.168.1.244
- **WHEN:** 2023-02-07 15:43:33 to 2023-02-08 04:17:06
- **WHAT Method:** Mirai DDoS ACK, Mirai DDoS GREETH, Mirai DDoS GREIP,
  Mirai DDoS HTTP
- **Evidence:** Multiple instances detected, high confidence scores
  ranging from 0.988 to 1.0, large number of distinct destination ports (up
  to 5,730)
- **Explanation:** This attack uses a botnet of infected devices to flood
  a target with traffic, causing it to crash or slow down. The high
  confidence scores and the large number of distinct ports indicate a
  significant threat from a Mirai botnet.

### Information Gathering
- **WHO:** 192.168.1.70
- **WHOM:** 192.168.1.90
- **WHEN:** 1970-01-01 05:07:29 to 1970-01-01 09:19:10
- **WHAT Method:** Information Gathering
- **Evidence:** 9,934 flows detected, 9,206 distinct destination ports,
  mean confidence score of 0.999
- **Explanation:** This attack involves collecting information about the
  target system to identify vulnerabilities. The high confidence score of
  0.999 suggests this is a real threat, likely aimed at gathering
  information about the network.
