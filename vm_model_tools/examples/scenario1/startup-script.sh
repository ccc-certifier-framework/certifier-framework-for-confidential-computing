#!/bin/bash

#########################################################################################
# Sample startup script in the vm
#########################################################################################

wait 3

mkdir /home/certifier || true
chown certifier /home/certifier || true
chmod 0750 /home/certifier || true
mkdir /home/certifier/cf_data || true
chown certifier /home/certifier/cf_data || true
chmod 0755 /home/certifier/cf_data || true

cp /.ssh/authorized_keys /root/.ssh

wait 1

# First, just hello world.  Later, call the certifier test programs.
startup_program.exe > /home/certifier/test_script
date >> /home/certifier/test_script
echo "" >> /home/certifier/test_script
wait 1

/scripts/run-vm-application.sh /scripts
