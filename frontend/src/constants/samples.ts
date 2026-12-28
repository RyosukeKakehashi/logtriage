/** Realistic sample logs for quick one-click ingestion and demo testing. */
export const SSH_BRUTE_FORCE_SAMPLE = [
  "Dec 27 14:10:01 bastion-01 sshd[10412]: Failed password for invalid user admin from 203.0.113.42 port 54321 ssh2",
  "Dec 27 14:10:03 bastion-01 sshd[10412]: Failed password for invalid user admin from 203.0.113.42 port 54321 ssh2",
  "Dec 27 14:10:06 bastion-01 sshd[10419]: Failed password for root from 203.0.113.42 port 54388 ssh2",
  "Dec 27 14:10:08 bastion-01 sshd[10419]: Failed password for root from 203.0.113.42 port 54388 ssh2",
  "Dec 27 14:12:30 bastion-01 sshd[10455]: Accepted publickey for deploy from 192.0.2.15 port 51234 ssh2: ED25519 SHA256:AbCdEf012345",
].join("\n");

export const NFTABLES_DROP_SAMPLE = [
  "Dec 27 14:20:01 fw-01 kernel: [14820.112004] [nft-drop] IN=eth0 OUT= SRC=203.0.113.55 DST=10.0.0.5 LEN=60 PROTO=TCP SPT=49821 DPT=22 WINDOW=64240 SYN",
  "Dec 27 14:20:02 fw-01 kernel: [14821.224110] [nft-drop] IN=eth0 OUT= SRC=203.0.113.55 DST=10.0.0.5 LEN=60 PROTO=TCP SPT=49822 DPT=23 WINDOW=64240 SYN",
  "Dec 27 14:20:03 fw-01 kernel: [14822.335220] [nft-drop] IN=eth0 OUT= SRC=203.0.113.55 DST=10.0.0.5 LEN=60 PROTO=TCP SPT=49823 DPT=445 WINDOW=64240 SYN",
  "Dec 27 14:20:04 fw-01 kernel: [14823.446330] [nft-drop] IN=eth0 OUT= SRC=203.0.113.55 DST=10.0.0.5 LEN=60 PROTO=TCP SPT=49824 DPT=3389 WINDOW=64240 SYN",
].join("\n");
