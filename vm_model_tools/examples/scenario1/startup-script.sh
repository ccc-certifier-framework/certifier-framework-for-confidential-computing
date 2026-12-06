#!/bin/bash

#########################################################################################
# Sample startup script in the vm
#########################################################################################

wait 3

mkdir /home/certifier || true
chown certifier /home/certifier || true
chmod 0750 /home/certifier || true

wait 1

# First, just hello world.  Later, call the certifier test programs.
startup_program.exe
exit 0
/scripts/run-application.sh
