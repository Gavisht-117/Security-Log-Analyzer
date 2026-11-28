Test log files for the Security Log Analyzer website
=====================================================

Drag any of these onto the Scan tab (or use: python analyze.py <file>).
All real files come from the HELD-OUT TEST captures, so the model never trained on them.
The website shows no ground truth for uploaded files; the notes below say what to expect.

Supported formats: Apache/Nginx combined access log, Linux auth.log, Linux syslog.

File                                  Lines   Source and what is in it
------------------------------------  ------  ------------------------------------------------------------
sample_access.log                         18  Hand-made demo: SQL injection, path traversal, XSS, a gobuster
                                              directory scan, normal pages.
sample_auth.log                           11  Hand-made demo: SSH brute force, successful root login,
                                              root wget download, normal cron session.
web_2025-10-02_access.log             14,413  Organization X web server, 2 Oct 2025. Contains the
                                              directory-scan day (scan rule) and SQLi/RCE probes.
                                              Scan this file on its own (website limit is 20,000 lines).
cam_ssh-apt_reposerver_access.log         27  CAM-LDS: attacker abusing the apt repository server (T1072).
cam_ssh-apt_reposerver_auth.log          144  CAM-LDS: SSH access and sudo use on the repo server during
                                              the attack.
cam_rootkit_videoserver_auth.log         135  CAM-LDS: rootkit scenario, auth log of the compromised host.
cam_rootkit_videoserver_syslog         2,458  CAM-LDS: rootkit scenario, syslog of the same host
                                              (mostly normal system messages).
ait_wilson_auth.log                      422  AIT-LDS v2.1: mostly normal activity with a small attack.

Result of one scan in balanced mode (flagged = attack + scan):
  web_2025-10-02_access.log           259 attack, 169 scan, 13,985 ok
  cam_ssh-apt_reposerver_access.log    27 attack
  cam_ssh-apt_reposerver_auth.log     117 attack, 27 ok
  cam_rootkit_videoserver_auth.log     69 attack, 66 ok
  cam_rootkit_videoserver_syslog      187 attack, 2,271 ok
  ait_wilson_auth.log                  17 attack, 405 ok

Some flags in the CAM auth logs are normal logins that happened during an attack run
(see the report's limitations: Linux labels cover whole attack steps).
Syslog has no year in its timestamps; the website assumes 2021 unless you change it.
