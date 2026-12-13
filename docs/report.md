# Incident report: web01 compromise (sample)

An outside address guessed the password of the 'deploy' account over SSH, logged in, ran a downloaded program, made it start every 5 minutes with cron, used sudo to pack the website folder into an archive, copied the archive to an outside server and deleted it. All times are UTC. The logs on web01 are written in Asia/Dubai time (UTC+4), so the same moment appears as 9 Dec 01:xx in auth.log and syslog.

| Time (UTC) | Finding | Evidence |
|---|---|---|
| 2026-12-08 21:02:05 | **F1** Password guessing against SSH begins from 203.0.113.45: 42 failed logins in about 7 minutes, for root, deploy and four account names that do not exist. | `var/log/auth.log:101`<br>`var/log/auth.log:163` |
| 2026-12-08 21:09:52 | **F2** The same address logs in as 'deploy' with a password, 45 seconds after its last failure. The login record agrees. | `var/log/auth.log:164`<br>`var/log/wtmp:3` |
| 2026-12-08 21:10:30 | **F3** The intruder checks who they are, the system, and their sudo rights. | `home/deploy/.bash_history:2`<br>`home/deploy/.bash_history:4`<br>`home/deploy/.bash_history:6` |
| 2026-12-08 21:12:10 | **F4** A file is downloaded from 198.51.100.7 to /tmp/.x. The filesystem shows /tmp/.x created one second later and owned by deploy (uid 1001). | `home/deploy/.bash_history:8`<br>`fs/body.txt:3` |
| 2026-12-08 21:12:25 | **F5** /tmp/.x is made executable (its ctime changes at 21:12:20) and then run (its atime is 21:12:25). | `home/deploy/.bash_history:10`<br>`home/deploy/.bash_history:12`<br>`fs/body.txt:3` |
| 2026-12-08 21:14:00 | **F6** Persistence: a cron job is added for deploy to run /tmp/.x every 5 minutes. The crontab file is created at the same second. | `home/deploy/.bash_history:14`<br>`fs/body.txt:4` |
| 2026-12-08 21:15:01 | **F7** The cron job starts firing and keeps running every 5 minutes until the end of the log (22:55:01Z), long after the intruder logged out. | `var/log/syslog:47`<br>`var/log/syslog:68` |
| 2026-12-08 21:20:00 | **F8** Using sudo as root, the website folder /var/www is packed into /tmp/.w.tgz. The website files show read access (atime) one second later, which fits tar reading them. | `home/deploy/.bash_history:16`<br>`var/log/auth.log:166`<br>`fs/body.txt:2` |
| 2026-12-08 21:23:40 | **F9** The archive is copied to 198.51.100.7 with scp, the same server the payload came from. The archive's atime (21:23:41) fits scp reading it. | `home/deploy/.bash_history:18`<br>`fs/body.txt:5` |
| 2026-12-08 21:26:02 | **F10** Covering tracks: the archive is deleted and 'history -c' is run. History survived because the server writes each command to disk as it runs (PROMPT_COMMAND='history -a'); 'history -c' only clears the shell's memory. | `home/deploy/.bash_history:20`<br>`home/deploy/.bash_history:22`<br>`fs/body.txt:5` |
| 2026-12-08 21:27:04 | **F11** The SSH session ends. | `var/log/auth.log:167`<br>`var/log/wtmp:4` |

## Open questions
- What does /tmp/.x do? It was run 21 times by cron. The file itself (inode 262150) should be collected and analysed offline.
- What was in the website folder? config.php normally holds database credentials, which should be treated as stolen and changed.
- How was the deploy password guessed in 42 tries? Check whether the password was weak or reused, and whether password login over SSH should be turned off.
- Did 198.51.100.7 connect again later? Firewall or flow logs are not part of this case.
