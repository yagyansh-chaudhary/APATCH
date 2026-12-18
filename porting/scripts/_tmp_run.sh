#!/bin/bash
B="/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build"
ls -la "$B" | head
echo "==== kptools help ===="
"$B/kptools-linux-x86_64" 2>&1 | head -60
