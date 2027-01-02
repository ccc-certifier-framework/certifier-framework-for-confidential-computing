# Using SEV VM's with the Certifier


Here we describe building a measure VM for use as an SEV environment
for a protected vm using the Certifier.

## Some definitions

$HOST_CERTIFIER_ROOT is the top level directory for the Certifier
repository on a development machine.  This is
~/src/github.com/certifier-framework-for-confidential-computing on
my machine.

$HOST_EXAMPLE_DIR is the directory containing the example application
and executables. This is $HOST_CERTIFIER_ROOT/vm_model_tools/examples/scenario1
for me.

$VM_INITRAM_DIR is the directory on the host disk where we 
copy vmlinuz and initrd.img.  It is HOST_EXAMPLE_DIR/tmp in
my tests.

$VM_INITRAM_CUSTOM_FOLDER is the directory where we unpack and
modify initrd.  It is $VM_INITRAM_DIR/custom_init in my
tests.

$HOST_LIB is the library directory on the host.  It is
/usr/lib/x86_64-linux-gnu on my machine.

$VM_IMAGES is where we put the final vmlinuz, initrd and the writable
hard disk when we run applications in the VM.  It is $HOST_EXAMPLE_DIR/vm_images
in my test.

$VM_APP_DIR is the directory on the VM for staging files.

We also use:

  $HOST_FS to mean "/" on the developer's machine.
  $VM_FS to mean "/" on the developer's machine.

But these are informational only.

Here are the defines, all these refer to the Host system.  Define them before
you continue:

```script

  export CERTIFIER_ROOT=/home/jlm/src/github.com/certifier-framework-for-confidential-computing
  export EXAMPLE_DIR=$CERTIFIER_ROOT/vm_model_tools/examples/scenario1
  export HOST_CERTIFIER_ROOT=/home/jlm/src/github.com/certifier-framework-for-confidential-computing
  export HOST_EXAMPLE_DIR=$HOST_CERTIFIER_ROOT/vm_model_tools/examples/scenario1
  export VM_INITRAM_DIR=$HOST_EXAMPLE_DIR/tmp
  export VM_INITRAM_CUSTOM_FOLDER=$VM_INITRAM_DIR/custom_init
  export VM_IMAGES=$HOST_EXAMPLE_DIR/vm_images
  export HOST_LIB=/usr/lib/x86_64-linux-gnu
  export VM_APP_DIR=/home/certifier
  export WRITEABLE_FS=certifier_writable_disk.img
  export VM_IMAGES=$HOST_EXAMPLE_DIR/vm_images
  export DOMAIN_NAME=dom0
  export POLICY_CERT_FILE_NAME=policy_cert_file.dom0
  export VM_IP="192.168.122.50"
  export HOST_IP="192.168.122.1"

```
All these, except for $VM_APP_DIR, refer to files on the Host system.

If you build a VM as part of running the automated SEV test in $HOST_EXAMPLE_DIR,
in principle, you need not read this document.  The instructions in
"instructions.md" there are complete.  For the tests in $HOST_EXAMPLE_DIR,
the test  scripts do all the work we describe here.  This document helps
describe those scripts and can serve as a guide for building your own VM


## Overview

The security of Certifier based protection relies on including the code and all
critical data used by the target VM being run under SEV being measured.
This includes any VM policy in the Linux target.  In a Certifier protected
VM environment, any program that can access the the Certifier primitives
(like cf_utility.exe) must be part of a measurement (or verified in another
way before being run) and so should start up scripts as well as the policy
certificates for the security domains the VM operates in.  These measured
quantities are not mutable once the target VM is built.  The resulting
measurement of the target VM is the "trust anchor" that is attested to
and compared to the security domain rules in which it runs by the Certifier
Policy Server.

The approach we use in these examples to fulfill the requirement stated above
is to build a locked-down and entirely memory resident operating system and
system disk containing all security related programs and configuration.
The measurement then consists of measuring the kernel image (vmlinuz) and
the filesystem (initrd.img).  This RAM based "disk" approach is also used
by Android and many embedded systems.  There are other approaches to achieving
this requirement that are described elsewhere.

Building a VM to use the Certifier using our approach requires building a
bootable kernel consisting of a compressed kernel (vmlinuz) and a persistant
file system in initrd containing all the executables and "trusted"
configuration files.  We use the terms "initrd" and intramfs" interchangeably
although there are some differences.

Ideally, to run such a target VM:

  1. You should use a secure measured hypervisor that is sev enlightened
  (when using SNP).  This hypervisor should be measured (to avoid single
  stepping attacks).  {describe in appendix later]
  2. Use the bootable kernel consisting of a compressed kernel
  (vmlinuz) and an initial (and in some cases persistent) file system
  initrd, described above.
  3. You must supply the hypervisor with a virutalization shim and a
  command line for the kernel you are booting.  This is usually QEMU
  but eventually, we'd like to use Firecracker.

However, this document focuses on step 2 and running the resulting VM in
the conventional way for testing.

To build the VM in step 2, we need to start with a "small" Linux OS.  You
could build our own but we will start with an existing one from Debian
called Trixie. Trixie is an AMD SEV-enabled server (either bare metal or
a confidential VM guest), based on 64 bit Debian 13.

You could also start with a Trixie  ISO and install it into a real or virtual
disk (for Trixie, get it at Link: https://www.debian.org/download) but we start
with a prebuilt virtual disk (get it at https://cdimage.debian.org/cdimage/cloud/).

After we get the virtual disk for an intermediate VHD configured properly, we use
these files to populate the final initrd filesystem for the "target VM."
This initrd file system which contains everything we need to measure; the
resulting vmlinuz and initrd constitute the final target VM.  This RAM based
"disk" approach is also used by Android and many embedded systems like routers.

Instructions for building and running the VM follow.


## Step 0 --- Install KVM (if you haven't already)

Most people already have a KVM installed.  If not, do the following on their
Host system.  If you already have a working KVM on your machine, skip to Step 1.
If not, see the Appendix below.



## Step by step instructions for building the target VM without cloud-init

In the following instructions, there are two operating systems involved.
The first is the "Host System," which is typically a development machine
with the Certifier Framework installed as well as any application specific
executables and libraries implementing the target application.  The other
Machine is a VHD based VM running under KVM (on the Host System) which
we refer to as the VHD System.


### Step 1 - Download a small Linux image and customize it

Use a browser to download a Trixie qcow image from https://cdimage.debian.org/cdimage/cloud.
You should get a file named something like debian-13-nocloud-amd64.qcow2.
The installation guide for Trixie is at https://www.debian.org/releases/trixie/installmanual.

Let's assume the image we downloaded is in ~/Downloads.

First, we'll need to install the initram tools, if they are not already installed:

```script

  apt update
  apt install guestfs-tools

```

Next, fix the image so you can log in.  You may first have to install a tool
called virt-customize:

```script

virt-customize -a /home/jlm/Downloads/debian-13-nocloud-amd64.qcow2 \
  --root-password password:certifier \
  --ssh-inject root:file:/home/jlm/.ssh/id_rsa.pub \
  --timezone America/Los_Angeles \
  --hostname certifier-vm-guest

  # -a /home/jlm/Downloads/debian-13-generic-amd64-20261123-2671.qcow2 \
  # --network bridge=br0,model=virtio  # if done via virt-install
  # --install vim,curl,qemu-guest-agent
  #   You can copy files here too
  # chmod 0600 /etc/netplan/*
  # netplan status
  # netplan apply

```

Next, import the image as a VM in your KVM using virt-manager.  You may have
to be root to do this.  I called my VHD based vm jlm-test-vm.  The
disk is /dev/vda in the VHD.  You can also use virt-install to build the
image, but, if you do, remember to include the argument

### Step 2 - Run the VM

Start the vm:

```script

  virtsh jlm-test-vm

```

or run it from the virt-manager.

Log in to the VM as root and add a certifier user:

```script

  adduser certifier
  usermod -aG sudo certifier

```

Among other things, this will create a directory called /home/certifier
on the VHD.

We need one more program for testing that we should compile on the
Host system:

```script

  pushd $HOST_EXAMPLE_DIR
    g++ -o startup_program.exe startup_program.cc
  popd

```

### Step 3 - Install some software in the VHD-based VM

You may have to install snpguest on VHD on your VHD.
(See note below).

You should definitely have it on your host.

The snpguest tool has to be compiled with rust, if you don't have the rust
environment on the host and you haven't built snpguest on this machine yet,
install it:

```shell

    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
    source "$HOME/.cargo/env"

```

Now download the snpguest tool:

```shell

  pushd $HOST_CERTIFIER_ROOT
    cd ../virtee
    git clone https://github.com/virtee/snpguest.git
    cd snpguest
    export SNPTOOL_DIR=$(pwd)
    cargo build -r
    # Check
    sudo ./snpguest ok
  popd

```

If you do this on a host with SEV and use that host for testing, you can get the ARK, ASK
and VCEK certs on the host and scp them to the VM you build, instead of copying
snpguest to the VM and doing it there.

If you ARE doing this on an SEV host:

```script

pushd $SNPTOOL_DIR/target/release
  mkdir certs || true
  ./snpguest certificates der ./certs
  ./snpguest fetch ca der ./certs milan -e vcek
  cp ./certs/*.der $HOST_EXAMPLE_DIR/provisioning
popd

```
#### Set up staging directories and install some software on the VHD

Set up some directories on the VHD for future use:

```script

  if [[ ! -e "$VM_APP_DIR " ]] ; then
    mkdir $VM_APP_DIR
    chown certifier $VM_APP_DIR
  fi

  if [[ ! -e "$VM_APP_DIR/bin" ]] ; then
    mkdir $VM_APP_DIR/bin
    chown certifier $VM_APP_DIR/bin
  fi
  if [[ ! -e "$VM_APP_DIR/scripts" ]] ; then
    mkdir $VM_APP_DIR/scripts
    chown certifier $VM_APP_DIR/scripts
  fi
  if [[ ! -e "$$VM_APP_DIR/libs" ]] ; then
    mkdir $VM_APP_DIR/libs
    chown certifier $VM_APP_DIR/libs
  fi
  if [[ ! -e "$VM_APP_DIR/cf_data" ]] ; then
    mkdir $VM_APP_DIR/cf_data
    chown certifier $VM_APP_DIR/cf_data
  fi
  if [[ ! -e "$VM_APP_DIR/app" ]] ; then
    mkdir $VM_APP_DIR/app
    chown certifier $VM_APP_DIR/app
  fi

```

Install openssh programs on the guest VHD VM for file transfer, we assume these are
already installed on the Host system:

```script

  # Install ssh programs
  apt update
  apt install openssh-client openssh-server

  # Optionally, enable copy/paste in VM
  # apt install spice-vdagent

  # You only need to do this if you did not use virt-customize to
  # inject your ssh keys above.
  mkdir /.ssh
  chmod 0700 /.ssh
  # Copy your public key so you can scp
  scp /home/.ssh/id_rsa root@$VM_IP:/.ssh/authorized_keys
  chmod 0600 /.ssh/authorized_keys

```

### Step 4 - Copy the programs, scripts, files and libraries you need to the VHD image staging area

Note that in the scripts to build the VM, this all happens automatically.

run-vm-application.sh is called from startup in the VM.
startup_program.exe is a test program called at startup.
The other executables are the certifier executables you need.


```script

  # Copy the certifier and application binaries to the VHD.
  # We assume you've already built the certifier on the Host.

  scp $HOST_CERTIFIER_ROOT/vm_model_tools/src/cf_key_server.exe root@$VM_IP:$VM_APP_DIR/bin
  scp $HOST_CERTIFIER_ROOT/vm_model_tools/src/cf_key_client.exe root@$VM_IP:$VM_APP_DIR/bin
  scp $HOST_CERTIFIER_ROOT/vm_model_tools/src/cf_utility.exe root@$VM_IP:$VM_APP_DIR/bin
  scp $HOST_EXAMPLE_DIR/startup_program.exe root@$VM_IP:$VM_APP_DIR/bin

  scp $HOST_CERTIFIER_ROOT/utilities/cpuid.exe root@$VM_IP:$VM_APP_DIR/bin
  scp $HOST_CERTIFIER_ROOT/utilities/signed_claim.exe root@$VM_IP:$VM_APP_DIR/bin
  scp $HOST_CERTIFIER_ROOT/utilities/print_packaged_claims.exe root@$VM_IP:$VM_APP_DIR/bin
  scp $HOST_CERTIFIER_ROOT/utilities/cert_utility.exe root@$VM_IP:$VM_APP_DIR/bin
  scp $HOST_CERTIFIER_ROOT/utilities/key_utility.exe root@$VM_IP:$VM_APP_DIR/bin

  # snpguest will be used to retrieve ARK, ASK and VCEK certs.
  # scp $SNPTOOL_DIR/snpguest root@$VM_IP:$VM_APP_DIR/bin

  # Add your own additional binaries

```

Copy policy cert:

```script

  # Copy the policy cert and domain name to the VHD staging area.
  # You may have to change the name.

  pushd $VM_INITRAM_DIR
    scp $HOST_EXAMPLE_DIR/provisioning/$POLICY_CERT_FILE_NAME root@$VM_IP:$VM_APP_DIR/$POLICY_CERT_FILE_NAME
    echo $DOMAIN_NAME > $VM_INITRAM_DIR/domain_name
    scp $VM_INITRAM_DIR/domain_name root@$VM_IP:$VM_APP_DIR

    # The following files are only needed for the simulated_enclave
    scp $HOST_EXAMPLE_DIR/cf_data/attest_key_file.bin  root@$VM_IP:$VM_APP_DIR/cf_data
    scp $HOST_EXAMPLE_DIR/cf_data/platform_key_file.bin  root@$VM_IP:$VM_APP_DIR/cf_data
    scp $HOST_EXAMPLE_DIR/cf_data/cf_utility.measurement  root@$VM_IP:$VM_APP_DIR/cf_data
    scp $HOST_EXAMPLE_DIR/cf_data/platform_attest_endorsement.bin   root@$VM_IP:$VM_APP_DIR/cf_data

    # later
    #scp $HOST_EXAMPLE_DIR/provisioning/ark.der root@$VM_IP:$VM_APP_DIR/cf_data
    #scp $HOST_EXAMPLE_DIR/provisioning/ask.der root@$VM_IP:$VM_APP_DIR/cf_data
    #scp $HOST_EXAMPLE_DIR/provisioning/vcek.der root@$VM_IP:$VM_APP_DIR/cf_data

  popd

```

Copy the scripts to the staging area:

```script

  scp $HOST_EXAMPLE_DIR/run-vm-application.sh  root@$VM_IP:$VM_APP_DIR/scripts
  scp $HOST_EXAMPLE_DIR/arg-processing.inc  root@$VM_IP:$VM_APP_DIR/scripts
  scp $HOST_EXAMPLE_DIR/obtain-application-secrets.sh  root@$VM_IP:$VM_APP_DIR/scripts
  scp $HOST_EXAMPLE_DIR/certify-deployed-machine.sh  root@$VM_IP:$VM_APP_DIR/scripts
  scp $HOST_EXAMPLE_DIR/startup-script.sh  root@$VM_IP:$VM_APP_DIR/scripts
  scp $HOST_EXAMPLE_DIR/startup-service.service  root@$VM_IP:$VM_APP_DIR/scripts

``

Now we'll stage additional libraries.  If you added binaries, remember to
run ldd or readelf on the binaries and add any additional libraries you need.

```script

  # Copy needed libraries into VHD staging area

  scp $HOST_LIB/libprotobuf.so.32 root@$VM_IP:$VM_APP_DIR/libs
  scp $HOST_LIB/libgflags.so.2.2 root@$VM_IP:$VM_APP_DIR/libs
  scp $HOST_LIB/libuuid.so.1 root@$vm_IP:$VM_APP_DIR/libs

  # The following are already in the target /usr/lib/x86_64-linux-gnu
  # scp $HOST_LIB/libcrypto.so.3 root@$VM_IP:$VM_APP_DIR/libs
  # scp $HOST_LIB/libssl.so.3 root@$VM_IP:$VM_APP_DIR/libs
  # scp $HOST_LIB/libstdc++.so.6 root@$VM_IP:$VM_APP_DIR/libs
  # scp $HOST_LIB/libc.so.6 root@$VM_IP:$VM_APP_DIR/libs
  # scp $HOST_LIB/libz.so.1 root@$VM_IP:$VM_APP_DIR/libs

  # If you added other binaries copy any additional libraries.

```

Copy the staged files to their final destination on the VM.

```script

  # On the VM
  export VM_APP_DIR=/home/certifier

  # scripts
  cp $VM_APP_DIR/scripts/* /scripts

  # bin
  cp $VM_APP_DIR/bin/* /usr/bin

  # libs
  cp $VM_APP_DIR/libs/libprotobuf.so.32 /usr/lib/x86_64-linux-gnu
  cp $VM_APP_DIR/libs/libgflags.so.2.2 /usr/lib/x86_64-linux-gnu
  cp $VM_APP_DIR/libs/libuuid.so.1 /usr/lib/x86_64-linux-gnu

  # policy cert and domain_name
  cp $VM_APP_DIR/$POLICY_CERT_FILE_NAME /etc
  cp $VM_APP_DIR/tmp/domain_name /etc

```

### TODO: Someday, we should reduce the final initrd filesystem size by removing unnecessary files.


### Step 5 - Unpack initrd on Host system

The next few steps should be performed as root.

```script

  sudo bash

  # copy the variable definitions again as root.

```

You should install the initram tools on the Host system, if you haven't done
so before:

```script

  # Install update-initramfs, mkinitramfs and mkinitrd as root
  apt update
  apt install initramfs-tools

  # Install cpio and gzip
  apt install cpio
  apt-get install gzip

```

Make sure openssl-server has started on the host.  (Probably not needed)

```script

  systemctl start sshd

```

Copy the vmlinuz and initrd from the VM.

```script

  # You might have to change the two exports.
  export VMLINUZ_NAME=vmlinuz-6.12.118+deb13-amd64
  export INITRD_NAME=initrd.img-6.12.118+deb13-amd64
  scp root@$VM_IP:/boot/$VMLINUZ_NAME $VM_INITRAM_DIR/vmlinuz
  scp root@$VM_IP:/boot/$INITRD_NAME $VM_INITRAM_DIR/initrd.img

```

Now extract the archive:

```script

  if [[ ! -e "$VM_INITRAM_DIR" ]] ; then
    mkdir $VM_INITRAM_DIR
    chown jlm:jlm $VM_INITRAM_DIR
  fi
  if [[ ! -e "$VM_INITRAM_CUSTOM_FOLDER" ]] ; then
    mkdir $VM_INITRAM_CUSTOM_FOLDER
    chown jlm:jlm $VM_INITRAM_CUSTOM_FOLDER
  fi

  pushd $VM_INITRAM_CUSTOM_FOLDER
    unmkinitramfs -v ../initrd.img .
    ls -l .
  popd

```

You should see something like this:

  lrwxrwxrwx  1 jlm jlm    7 Nov  3 12:08 bin -> usr/bin
  drwxr-xr-x  3 jlm jlm 4096 Nov  3 12:08 conf
  drwxr-xr-x 10 jlm jlm 4096 Nov  3 12:08 etc
  -rwxr-xr-x  1 jlm jlm 7827 Apr  2  2026 init
  drwxr-xr-x  3 jlm jlm 4096 Nov  3  2025 kernel
  lrwxrwxrwx  1 jlm jlm    7 Nov  3 12:08 lib -> usr/lib
  lrwxrwxrwx  1 jlm jlm    9 Nov  3 12:08 lib64 -> usr/lib64
  drwxr-xr-x  2 jlm jlm 4096 Nov  3 12:08 run
  lrwxrwxrwx  1 jlm jlm    8 Nov  3 12:08 sbin -> usr/sbin
  drwxr-xr-x  9 jlm jlm 4096 Nov  3 12:08 scripts
  drwxr-xr-x  9 jlm jlm 4096 Nov  3 12:08 usr
  drwxr-xr-x  4 jlm jlm 4096 Nov  3 12:08 var


### Step 6 - Copy the needed files from the intermediate VHD staging areas to the target initrd

Now move the files from the VHD to the initrd, we have to tar on VHD first to
preserve symbolic links.

On VHD:

```script

  pushd /
    tar cvf scripts.tar scripts
    tar cvf etc.tar etc
    tar cvf usr_bin.tar usr/bin
    tar cvf usr_lib.tar usr/lib
    tar cvf var.tar var
    tar cvf usr_sbin.tar usr/sbin
    tar cvf usr_share.tar usr/share
  popd

```

```script

  scp root@$VM_IP:/scripts.tar $VM_INITRAM_DIR
  scp root@$VM_IP:/etc.tar $VM_INITRAM_DIR
  scp root@$VM_IP:/usr_bin.tar $VM_INITRAM_DIR
  scp root@$VM_IP:/usr_lib.tar $VM_INITRAM_DIR
  scp root@$VM_IP:/var.tar $VM_INITRAM_DIR
  scp root@$VM_IP:/usr_sbin.tar $VM_INITRAM_DIR
  scp root@$VM_IP:/usr_share.tar $VM_INITRAM_DIR

  # Don't copy /home
```

Remove the tars from the VHD:

```scripts
  pushd /
    rm ./*.tar
  popd
```

Untar moved files and remove tars:

```script

  pushd $VM_INITRAM_CUSTOM_FOLDER
    tar xvf scripts.tar
    tar xvf usr_bin.tar
    tar xvf usr_lib.tar
    tar xvf var.tar
    tar xvf usr_share.tar

    rm scripts.tar
    rm usr_bin.tar
    rm usr_lib.tar
    rm var.tar
    rm usr_share.tar
  popd

```

Fix files and links on the local machine.

```script

  pushd $VM_INITRAM_CUSTOM_FOLDER/etc/systemd/system
    cp $HOST_EXAMPLE_DIR/startup-service.service ./startup-service.service
    pushd sysinit.target.wants
      mv ./startup-service.service ./startup-service.service.old  || true
      ln -s ../startup-service.service ./startup-service.service
    popd
  popd

  pushd $VM_INITRAM_CUSTOM_FOLDER/lib/systemd/system
    rm default.target
    ln -s ./graphical.target ./default.target
    # later: ln -s ./multi-user.target ./default.target
  popd

```

Change file permissions, if needed:

```script

  chmod +x $VM_INITRAM_CUSTOM_FOLDER/usr/bin/startup_program.exe
  chmod +x $VM_INITRAM_CUSTOM_FOLDER/scripts/startup-script.sh
  chmod +x $VM_INITRAM_CUSTOM_FOLDER/scripts/run-application.sh

```

Fix fstab and journald for systemd:

```script

  pushd $VM_INITRAM_CUSTOM_FOLDER/etc
    cp $HOST_EXAMPLE_DIR/fstab fstab
  popd

  pushd $VM_INITRAM_CUSTOM_FOLDER/etc/systemd
    cp $HOST_EXAMPLE_DIR/journald.conf journald.conf
  popd

  pushd $VM_INITRAM_CUSTOM_FOLDER/lib/systemd/system/multi-user.target.wants
    # rm ./dbus.service
    # rm ./systemd-logind.service
    # e2scrub_reap.service
  popd

```

### Step 7 - Make a new virtual file system

We create and format a VHD which will be mounted as /home and used as writable filesystem
by certifier applications.

```script

  # New VHD is in $HOST_EXAMPLE_DIR/vm_images, it will be an image file.

  mkdir $VM_IMAGES || true

  # Create and format it
  qemu-img create -f raw $VM_IMAGES/$WRITEABLE_FS 5G

  # You can check it with
  qemu-img info $VM_IMAGES/$WRITEABLE_FS

  # Load nbd and partition
  modprobe nbd max_part=16 --first-time
  # apt install gparted   # if not installed

  # Make a filesystem
  # mknod -m 0660 /dev/nbd0 b 43 0  # should already be there
  qemu-nbd -f raw -c /dev/nbd0 $VM_IMAGES/$WRITEABLE_FS

  lsblk -f

  # create partition table and partition
  gparted /dev/nbd0
  qemu-nbd -f raw --connect=/dev/nbd0 $VM_IMAGES/$WRITEABLE_FS
  mkfs.ext4 /dev/nbd0
  qemu-nbd --disconnect /dev/nbd0

  # The initialization script will ensure there is a /home/certifier
  # directory owned by the certifier user.

```

### Step 8 - Modify the init script in the initrd filesystem

Make changes to init ($VM_INITRAM_CUSTOM_FOLDER/init) to ensure it remains the
root file system in the target VM.  init mounts a  writable filesystem is at /root.
The command line to start the VM thinks this is the final disk based filesystem
but it isn't.

Top level directories should be owned by root.

```script

  # chown -h root:root /var /etc /run /usr /sbin /usr/bin /usr/lib /usr/lib64 /usr/sbin
  # cd $VM_INITRAM_CUSTOM_FOLDER/lib/systemd/system
  # ln -s ./graphical.target ./default.target

```

Install ssh key:

```script

pushd $VM_INITRAM_CUSTOM_FOLDER
  mkdir .ssh
  chmod 0700 .ssh
  cp /home/jlm/.ssh/id_rsa.pub .ssh/authorized_keys
  chmod 0600 .ssh/authorized_keys
  # These should be owned by root.
popd

```

Edit $VM_INITRAM_CUSTOM_FOLDER/init.  Just after pre-mount and just before break mount
around line 243, insert:

```script

  # Fix init for our ramdisk
  ROOT=
  mkdir /home || true
  chmod 0755 /home || true
  mount /dev/vda /home
  mkdir /home/certifier || true
  # /usr/bin/bash  # use this for debug
  echo "Starting systemd"
  exec /lib/systemd/systemd
  echo "Systemd complete (shouldn't happen)"

  You can use the following to resize the ramdisk
  # mount -o remount,size=8G /  # use this for debug
  # mount -o remount,size=8G /run

```

This does PROC 1 initialization and it should never return.
During boot none of the rest of the init file matters so you can comment it out.
The "/usr/bin/bash" line is for debugging, you can comment it out or just exit from it
when it runs.


### Step 9 - Repack initrd

Recompress initrd.img.  On the host:

You may need to inject special drivers for your VM.  Make sure
your module names (e.g., virtio_blk, virtio_net) are listed in
/etc/initramfs-tools/modules, then update (you may have to be root):

```script

  pushd $VM_INITRAM_CUSTOM_FOLDER
    find . -print0 | cpio --null -o -H newc | gzip -c > ../new_initrd.img
  popd

```


### Step 10 - Copy the resulting kernel image and initrd for distribution

```script

pushd $VM_INITRAM_DIR
  cd ..
  mkdir $VM_IMAGES|| true

  # -6.12.118+deb13-amd
  cp $VM_INITRAM_DIR/new_initrd.img $VM_IMAGES/initrd.img
  cp $VM_INITRAM_DIR/vmlinuz  $VM_IMAGES/vmlinuz
popd

```

Congratulations, you now you have the files for your target VM in $VM_IMAGES.

Now, follow the instructions in instructions.md for the test.


### Later - Disable logins and services in the final VM


-------------------------------------------------


###  Appendix background KVM instructions


To build a boot image under KVM with the vmlinuz and initrd.img you built:

```script

  apt install virt-viewer

  ## Check Virtualization Support

```script

  egrep -c '(vmx|svm)' /proc/cpuinfo
  lscpu | grep Virtualization
  # how many cpu's do you have?
  nproc

```

### Check KVM module is available

```script

lsmod | grep kvm

```

If virtualization is disabled, enable it in BIOS/UEFI settings.

### Install KVM and Tools

```script

  # Install
  sudo apt update
  sudo apt install qemu-system libvirt-daemon-system libvirt-clients bridge-utils virtinst virt-manager -y
  # Verify installation
  virsh --version
  qemu-system-x86_64 --version

```

### Configure User Permissions

```script

# Add your user to libvirt and kvm groups
  sudo usermod -aG libvirt $USER
  sudo usermod -aG kvm $USER

```

### Apply changes (or log out and back in)

```script

  sudo apt install util-linux-extra
  newgrp libvirt
  # Start libvirt daemon
  sudo systemctl start libvirtd

```

### Enable on boot

```script

  sudo systemctl enable libvirtd

```

### Check status

```script

sudo systemctl status libvirtd

```

### Check KVM is working

```script

virsh list --all

```

### Check default network

```script

virsh net-list --all

```

### If default network is inactive, start it

```script

sudo virsh net-start default
sudo virsh net-autostart default

```

To run VM's use virt-manager or virtsh

```script
virt-manager
    1. Click "Create a new virtual machine"
    2. Select installation method (ISO)
    3. Choose OS type and version
    4. Allocate RAM and CPUs
    5. Create disk image
    6. Name VM and configure network
    7. Begin installation

virsh list --all
```

### Some commands you might use

```script
# List all VMs
virsh list --all

# Start VM
virsh start ubuntu-vm

# Shutdown VM gracefully
virsh shutdown ubuntu-vm

# Force stop VM
virsh destroy ubuntu-vm

# Reboot VM
virsh reboot ubuntu-vm

# Suspend VM
virsh suspend ubuntu-vm

# Resume VM
virsh resume ubuntu-vm
VM Information

# VM details
virsh dominfo ubuntu-vm

# VM configuration XML
virsh dumpxml ubuntu-vm

# Console access
virsh console ubuntu-vm

# VNC display info
virsh vncdisplay ubuntu-vm
Delete VM

# Remove VM (keeps disk)
virsh undefine ubuntu-vm

# Remove VM and disk
virsh undefine ubuntu-vm --remove-all-storage
```

To create a vm using virt-install:

```script

# The following is notional for now.

virt-install image create \
    --container-format bare \
    --network bridge=br0,model=virtio
    --disk-format qcow2 \
    --property hw_disk_bus=scsi \
    --property hw_scsi_model=virtio-scsi \
    --property os_type=linux \
    --property os_distro=debian \
    --property os_admin_user=debian \
    --property os_version='10.9.1' \
    --public \
    --file debian-13-generic-amd64-20250811-2201.qcow2 \
    debian-13-generic-amd64-20250811-2201.qcow2

virt-install \
  --name jlm-test-vm\
  --ram 4096 \
  --vcpus 2 \
  --disk path=/var/lib/libvirt/images/vm-nat.qcow2,size=20 \
  --network network=default,model=virtio \
  --cdrom /path/to/image.iso
```


# Appendix 2 -Notes on networking

In a KVM/QEMU setup, a network bridge starts through your host's network manager
or libvirt service—not inside the guest VM itself. The bridge acts as a virtual
Layer 2 switch on the host, and when a VM starts, its virtual network interface
(vnetX) attaches to that bridge.

1. Host network service brings up the bridge (br0)
   A persistent bridge (such as br0) is usually created via NetworkManager
     (nmcli or nmtui), Netplan, or systemd-networkd.
   When the host boots (or when you apply/activate the network profile),
     the host brings the bridge interface up, attaches the physical
     Ethernet interface as a member/slave, and assigns the IP configuration
     to the bridge rather than the raw Ethernet port.  (Note: If you use libvirt's
         default NAT network, libvirtd starts its own virtual bridge, typically
         virbr0, automatically when the network is set to autostart.)
2. VM startup plugs a tap/vnet interface into the bridge
    When you start a KVM guest configured to use the bridge (via virt-manager,
       virsh, or virt-install), QEMU/libvirt creates a virtual tap/vnet interface
       for that VM and links it into the bridge.
    For unprivileged (qemu:///session) VMs using a bridge helper,
       /usr/lib/qemu/qemu-bridge-helper (with SUID permissions) and
       /etc/qemu/bridge.conf allow the VM process to attach to an allowed bridge.
3. Guest VM gets on the network
    Once attached to the bridge, the guest VM sends traffic directly onto the
       bridged network segment and typically receives an IP address from the
       local router's DHCP server (or uses a static IP on that subnet).

# Appendix 3 - qemu

To direct boot with the vmlinuz and initrd.img you build:

```script

  qemu-system-x86_64 \
    -name jlm-new-vm -enable-kvm -m 4G -smp 2 \
    -kernel $VM_IMAGES/vmlinuz \
    -initrd $VM_IMAGES/initrd.img \
    -append "console=ttyS0 systemd.ssh_auto=no apparmor=0" \
    -drive file=$VM_IMAGES/$WRITEABLE_FS,format=raw,if=virtio \
    -vga virtio -display gtk

    # add init=/usr/bin/bash for debug
    # -append "rdinit=/init root=tmpfs console=ttyS0 init=/usr/bin/bash" \

```

A FAILED to start D-Bus System Message Bus error inside a QEMU guest almost
always comes down to a missing or misconfigured machine-ID, /run tmpfs mount
issue, stale PID/socket file, or a direct-boot initrd/kernel mismatch
(especially if you just switched from normal boot to -kernel/-initrd).

You can direct boot from virt-manager. To configure a direct kernel boot
in virt-manager:

  1. Create the VM in virt-manager with your CPU, RAM, disk, and network settings.
  2. Open the VM's Details (i icon) -> Overview -> XML tab (or edit via virsh edit <vm-name>).
  3. Inside <os>, add <kernel>, <initrd>, and optional <cmdline> elements with full host paths:

You can also use libvirt.

systemctl enable --now ssh.service

### Appendix testing on VHD based OS:

Here are some copy/test commands for testing. you are not expected to understand this.

```script

  # Variables
  export HOST_CERTIFIER_ROOT=/home/jlm/src/github.com/certifier-framework-for-confidential-computing
  export HOST_EXAMPLE_DIR=$HOST_CERTIFIER_ROOT/vm_model_tools/examples/scenario1
  export VM_INITRAM_DIR=$HOST_EXAMPLE_DIR/tmp
  export VM_INITRAM_CUSTOM_FOLDER=$VM_INITRAM_DIR/custom_init
  export VM_IMAGES=$HOST_EXAMPLE_DIR/vm_images
  export HOST_LIB=/usr/lib/x86_64-linux-gnu
  export VM_APP_DIR=/home/certifier 
  export WRITEABLE_FS=certifier_writable_disk.img
  export VM_IMAGES=$HOST_EXAMPLE_DIR/vm_images
  export DOMAIN_NAME=dom0
  export POLICY_CERT_FILE_NAME=policy_cert_file.dom0
  export VM_IP="192.168.122.50"
  export HOST_IP="192.168.122.1"

  # Staging
  scp $HOST_CERTIFIER_ROOT/vm_model_tools/src/cf_key_server.exe root@$VM_IP:$VM_APP_DIR/bin
  scp $HOST_CERTIFIER_ROOT/vm_model_tools/src/cf_key_client.exe root@$VM_IP:$VM_APP_DIR/bin
  scp $HOST_CERTIFIER_ROOT/vm_model_tools/src/cf_utility.exe root@$VM_IP:$VM_APP_DIR/bin
  scp $HOST_EXAMPLE_DIR/startup_program.exe root@$VM_IP:$VM_APP_DIR/bin
  scp $HOST_CERTIFIER_ROOT/utilities/cpuid.exe root@$VM_IP:$VM_APP_DIR/bin
  scp $HOST_CERTIFIER_ROOT/utilities/signed_claim.exe root@$VM_IP:$VM_APP_DIR/bin
  scp $HOST_CERTIFIER_ROOT/utilities/print_packaged_claims.exe root@$VM_IP:$VM_APP_DIR/bin
  scp $HOST_CERTIFIER_ROOT/utilities/cert_utility.exe root@$VM_IP:$VM_APP_DIR/bin
  scp $HOST_CERTIFIER_ROOT/utilities/key_utility.exe root@$VM_IP:$VM_APP_DIR/bin

  # Script staging
  scp $HOST_EXAMPLE_DIR/run-vm-application.sh  root@$VM_IP:$VM_APP_DIR/scripts
  scp $HOST_EXAMPLE_DIR/arg-processing.inc  root@$VM_IP:$VM_APP_DIR/scripts
  scp $HOST_EXAMPLE_DIR/obtain-application-secrets.sh  root@$VM_IP:$VM_APP_DIR/scripts
  scp $HOST_EXAMPLE_DIR/certify-deployed-machine.sh  root@$VM_IP:$VM_APP_DIR/scripts
  scp $HOST_EXAMPLE_DIR/startup-script.sh  root@$VM_IP:$VM_APP_DIR/scripts
  scp $HOST_EXAMPLE_DIR/startup-service.service  root@$VM_IP:$VM_APP_DIR/scripts

  # Direct script
  scp $HOST_EXAMPLE_DIR/run-vm-application.sh  root@$VM_IP:/scripts
  scp $HOST_EXAMPLE_DIR/arg-processing.inc  root@$VM_IP:/scripts
  scp $HOST_EXAMPLE_DIR/obtain-application-secrets.sh  root@$VM_IP:/scripts
  scp $HOST_EXAMPLE_DIR/certify-deployed-machine.sh  root@$VM_IP:/scripts
  scp $HOST_EXAMPLE_DIR/startup-script.sh  root@$VM_IP:/scripts
  scp $HOST_EXAMPLE_DIR/startup-service.service  root@$VM_IP:/scripts

  # Certifier file staging
  scp $HOST_EXAMPLE_DIR/provisioning/$POLICY_CERT_FILE_NAME root@$VM_IP:$VM_APP_DIR/$POLICY_CERT_FILE_NAME
  echo $DOMAIN_NAME > $VM_INITRAM_DIR/domain_name
  scp $VM_INITRAM_DIR/domain_name root@$VM_IP:$VM_APP_DIR
  # On VHD
  cp $POLICY_CERT_FILE_NAME /etc
  cp domain_name /etc

  # Certifier direct
  scp $HOST_EXAMPLE_DIR/provisioning/$POLICY_CERT_FILE_NAME root@$VM_IP:/etc
  scp $VM_INITRAM_DIR/domain_name root@$VM_IP:/etc
  scp $HOST_CERTIFIER_ROOT/vm_model_tools/src/cf_utility.exe root@$VM_IP:/usr/bin
  scp -r $HOST_EXAMPLE_DIR/cf_data root@$VM_IP:/home/certifier
  scp $HOST_EXAMPLE_DIR/cf_data/cf_utility.measurement root@$VM_IP:/home/certifier/cf_data

  # The following files are only needed for the simulated_enclave
  scp $HOST_EXAMPLE_DIR/cf_data/attest_key_file.bin  root@$VM_IP:$VM_APP_DIR/cf_data
  scp $HOST_EXAMPLE_DIR/cf_data/platform_key_file.bin  root@$VM_IP:$VM_APP_DIR/cf_data
  scp $HOST_EXAMPLE_DIR/cf_data/cf_utility.measurement  root@$VM_IP:$VM_APP_DIR/cf_data
  scp $HOST_EXAMPLE_DIR/cf_data/platform_attest_endorsement.bin   root@$VM_IP:$VM_APP_DIR/cf_data

  # later
  #scp $HOST_EXAMPLE_DIR/provisioning/ark.der root@$VM_IP:$VM_APP_DIR/cf_data
  #scp $HOST_EXAMPLE_DIR/provisioning/ask.der root@$VM_IP:$VM_APP_DIR/cf_data
  #scp $HOST_EXAMPLE_DIR/provisioning/vcek.der root@$VM_IP:$VM_APP_DIR/cf_data

  # Running the tests on host new key
  ./run-test-scenario1.sh  -bss 0 -ccf 0 -loud 1 -et2 simulated-enclave \
   -pk 1 -dn dom0 -pn cf-utility -pfn policy.bin  -remote-vm 1
  # Running the tests on host retain key
  ./run-test-scenario1.sh  -bss 0 -ccf 0 -loud 1 -et2 simulated-enclave \
   -pk 0 -dn dom0 -pn cf-utility -pfn policy.bin  -remote-vm 1
  # simple server only
   cd service
   ../run-policy-server.sh  -bss 0 -ccf 0 -loud 1 -et2 simulated-enclave \
   -pk 0 -dn dom0 pn cf-utility -pfn policy.bin  -remote-vm 1 -psa "192.168.122.1"

   $HOST_CERTIFIER_ROOT/certifier_service/simpleserver \
            --host="192.168.122.1" \
            --policy_key_file="policy_key_file" \
            --policy_cert_file="policy_cert_file.dom0" \
            --policyFile="policy.bin" \
            --readPolicy=true > certout.txt &

   /home/jlm/src/github.com/certifier-framework-for-confidential-computing/certifier_service/simpleserver  --policy_key_file=policy_key_file  --policy_cert_file=policy_cert_file.dom0 --policyFile=policy.bin --readPolicy=true

  CLIENT_IN_FILE="./cf_data/client.in"
  CLIENT_OUT_FILE="./cf_data/client.out"

  /usr/bin/cf_key_client.exe \
    --policy_domain_name=dom0 \
    --encrypted_cryptstore_filename=cryptstore.dom0.deployed \
    --enclave_type=simulated-enclave \
    --policy_store_filename=policy_store.dom0.deployed \
    --policy_key_cert_file=/etc/policy_cert_file.dom0 \
    --data_dir="/home/certifier/" \
    --resource_name=key-client-test-key \
    --version=0 \
    --input_format=raw \
    --output_format=raw \
    --input_file=$CLIENT_IN_FILE \
    --output_file=$CLIENT_OUT_FILE \
    --action=retrieve \
    --key_server_url="192.168.122.1" \
    --key_server_port=8120 \
    --tpm_device="" \
    --seal_hierarchy_file_name="" \
    --quote_hierarchy_file_name=""



   LD_LIBRARY_PATH=$HOST_EXAMPLE_DIR/certifier_service/teelib:$LD_LIBRARY_PATH
   LD_LIBRARY_PATH=$HOST_EXAMPLE_DIR/certifier_service/graminelib:$LD_LIBRARY_PATH
   LD_LIBRARY_PATH=$HOST_EXAMPLE_DIR/certifier_service/tpmlib:$LD_LIBRARY_PATH
   LD_LIBRARY_PATH=$HOST_EXAMPLE_DIR/certifier_service/oelib:$LD_LIBRARY_PATH
   LD_LIBRARY_PATH=$HOST_EXAMPLE_DIR/certifier_service/isletlib:$LD_LIBRARY_PATH

   ldconfig $HOST_EXAMPLE_DIR/certifier_service/teelib $HOST_EXAMPLE_DIR/certifier_service/graminelib $HOST_EXAMPLE_DIR/certifier_service/tpmlib $HOST_EXAMPLE_DIR/certifier_service/oelib $HOST_EXAMPLE_DIR/certifier_service/isletlib
   sudo ss -tunlp

```

## Old and out of date instructions


### Step 3 - Enable networking

Note: This is done automatically  by the scripts and is included as
informative.  Generally, you should NOT do this and skip to step 4.

In the running VM you started up:

```script

  # Normally, enp1s0 is the ethernet device the NAT sets up.

  # Note: You only have to do this if the NW hasn't started in the VM
  # In the VM, if you can ping, say microsoft.com, you should skip to
  # installing  SW in the VM.
  # Normally, enp1s0 is the ethernet device the NAT sets up.
  # ip link set enp1s0 up
  ip address add 192.168.122.1 dev enp1s0
  ip link add br0 type bridge
  ip link set br0 up
  ip link set enp1s0 master br0
  netplan apply
  resolvectl

  # useful commands:
  #   virsh net-dumpxml default
  #   ip route show
  #   iptables -vnL
  #   ip addr
  #   ls /sys/class/net
  #   virsh list --all

```
