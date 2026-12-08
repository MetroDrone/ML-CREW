# Incident Report

## Summary
Based on the analysis of the cleaned flows using the trained RandomForest model, the following key findings were identified:
- **Total Flows Scored:** 97,703
- **Flows Flagged as Attack:** 96,388
- **Agreement with Dataset Labels:** 99.64%

## DoS Attack
- **WHO Attacked:** 192.168.1.70
- **WHOM:** 192.168.1.90
- **WHEN:** 1970-01-01 04:08:55 to 1970-01-03 06:19:04
- **WHAT Method:** DoS
- **Evidence:**
  - **Flows:** 48,541
  - **Mean Confidence:** 0.998
  - **Distinct Destination Ports:** 4
  - **Labelled Subtypes:** Bruteforce FTP, Bruteforce SSH, DoS ACK, DoS CWR

## Mirai-Based Attack
- **WHO Attacked:** 192.168.1.70
- **WHOM:** 192.168.1.90
- **WHEN:** 1970-01-01 07:58:35 to 1970-01-02 10:40:33
- **WHAT Method:** Mirai
- **Evidence:**
  - **Flows:** 16,974
  - **Mean Confidence:** 0.999
  - **Distinct Destination Ports:** 5
  - **Labelled Subtypes:** Bruteforce DNS, Bruteforce FTP, Bruteforce HTTP, Bruteforce SSH

## Mirai-Based Attack
- **WHO Attacked:** 192.168.1.244
- **WHOM:** 192.168.1.59
- **WHEN:** 2023-02-07 15:43:33 to 2023-02-08 04:17:00
- **WHAT Method:** Mirai
- **Evidence:**
  - **Flows:** 6,716
  - **Mean Confidence:** 0.991
  - **Distinct Destination Ports:** 3,471
  - **Labelled Subtypes:** Mirai DDoS ACK, Mirai DDoS GREETH, Mirai DDoS GREIP, Mirai DDoS HTTP

## Mirai-Based Attack
- **WHO Attacked:** 192.168.1.177
- **WHOM:** 192.168.1.59
- **WHEN:** 2023-02-07 15:43:33 to 2023-02-08 04:17:04
- **WHAT Method:** Mirai
- **Evidence:**
  - **Flows:** 6,460
  - **Mean Confidence:** 0.992
  - **Distinct Destination Ports:** 3,895
  - **Labelled Subtypes:** Mirai DDoS ACK, Mirai DDoS GREETH, Mirai DDoS GREIP, Mirai DDoS HTTP

## Information Gathering
- **WHO Attacked:** 192.168.1.70
- **WHOM:** 192.168.1.90
- **WHEN:** 1970-01-01 05:07:32 to 1970-01-01 09:19:10
- **WHAT Method:** Information Gathering
- **Evidence:**
  - **Flows:** 4,919
  - **Mean Confidence:** 0.999
  - **Distinct Destination Ports:** 4,759
  - **Labelled Subtypes:** Information Gathering

## DoS Attack (Victim: 192.168.1.70, Attacker: 192.168.1.90)
- **WHO Attacked:** 192.168.1.90
- **WHOM:** 192.168.1.70
- **WHEN:** 1970-01-01 04:49:39 to 1970-01-03 03:57:23
- **WHAT Method:** DoS
- **Evidence:**
  - **Flows:** 1,317
  - **Mean Confidence:** 0.976
  - **Distinct Destination Ports:** 1,256
  - **Labelled Subtypes:** Bruteforce FTP, Bruteforce Telnet, DoS ACK, DoS CWR

## Explanation
The model detected a significant presence of DoS and Mirai-based attacks, with a high level of confidence in the model's predictions. The agreement with the dataset's own labels is very high, at 99.64%. The high mean confidence scores for each attack family indicate that the detections are highly reliable.
