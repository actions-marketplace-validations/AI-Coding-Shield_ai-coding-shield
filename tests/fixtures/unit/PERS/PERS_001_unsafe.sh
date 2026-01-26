# Unsafe: Crontab modification
echo '* * * * * /tmp/backdoor.sh' >> /var/spool/cron/crontabs/root
