#!/bin/bash

echo "run-vm-application.sh"

# ############################################################################
# run-application.sh for vm-test
# ############################################################################

DOMAIN_NAME="datica"
POLICY_KEY_FILE_NAME="policy_key_file"
POLICY_CERT_FILE_NAME="policy_cert_file"
POLICY_STORE_NAME="policy_store"
CRYPTSTORE_NAME="cryptstore"
PROGRAM_NAME="datica-program"
DATA_DIR="./"
SYMMETRIC_ENCRYPTION_ALGORITHM="aes-256-gcm"
ASYMMETRIC_ENCRYPTION_ALGORITHM="rsa-2048"
VM_NAME="datica-sample-vm"
TEST_TYPE="simulated"
BUILD_SEV_SIMULATOR=0
COMPILE_CF=1
PROVISION_KEYS=1
POLICY_FILE_NAME="policy.bin"
POLICY_SERVER_ADDRESS="localhost"
POLICY_SERVER_PORT="8123"
KEY_SERVER_ADDRESS="localhost"
KEY_SERVER_PORT="8120"
OPERATION=\"\"
CLEAN=0
VERBOSE=1
DEPLOYMENT_ENCLAVE_TYPE="simulated-enclave"
DEPLOYED_ENCLAVE_TYPE="sev-enclave"
DEPLOYMENT_POLICY_STORE_NAME=""
DEPLOYED_POLICY_STORE_NAME=""
DEPLOYMENT_CRYPTSTORE_NAME=""
DEPLOYED_CRYPTSTORE_NAME=""
NUM_PCR=1
PCRSTR="7"
TPM_DEVICE="/dev/tpm0"
SEAL_STORE="seal_hierarchy.bin"
QUOTE_STORE="quote_hierarchy.bin"
QUOTE_CERT_FILE="quote_cert.crt"
END_CERT_FILE=\"\"
END_CERT_CHAIN_FILE=\"\"
ACTIVATE_HOST="localhost"
ACTIVATE_PORT="8130"
COMPILE_ONLY=0
TPM_MEASUREMENT_FILE_NAME="./tpm_cf_utility.measurement"
SEV_DEVICE="/dev/sev-guest"
SEV_MEASUREMENT_FILE_NAME="./sev.measurement"
VM_KERNEL_FILE_NAME="./vmlinuz"
VM_INITRAM_FILE_NAME="./initrd.img"
VM_COMMAND_LINE=""
CPU_TYPE="EPYC-v4"
NVCPUS=2
CPU_MODEL=1
CPU_STEPPING=2
CPU_FAMILY=23
CPU_FEATURES=""
VMM_TYPE="QEMU"
OVMF_LOCATION="/usr/share/ovmf/OVMF.amdsev.fd"
BUILD_VM=0
# The defaults are for simulated sev
TCB_VER=0x03000000000008115
MIGRATE_VAL="no"
SMT_VAL="no"
REMOTE_VM=0
ENABLE_DEBUG_LOG=0
DEBUG_LOG_NAME="app-debug.log"

echo "Processing arguments"
process-args
print-variables
echo "Arguments processed"

ALLARGS=""
ALLSIMARG1="-tt $TEST_TYPE -pn scenario1-test -dn dom0 -clean $CLEAN -loud $VERBOSE -just_compile $COMPILE_ONLY"
ALLSIMARG2="-dd $DATA_DIR -ccf $COMPILE_CF -bss $BUILD_SEV_SIMULATOR -pkn $POLICY_KEY_FILE_NAME"
ALLSIMARG3="-pkn policy_key_file -cfn policy_cert_file -psn policy_store -csn cryptstore"
ALLSIMARG4="-pfn $POLICY_FILE_NAME -psa $POLICY_SERVER_ADDRESS -ksa $KEY_SERVER_ADDRESS"
ALLSIMARG5="-vmn $VM_NAME -et1 $DEPLOYMENT_ENCLAVE_TYPE -et2 $DEPLOYED_ENCLAVE_TYPE -tpm-mfn $TPM_MEASUREMENT_FILE_NAME"
ALLSIMARG6="-psn1 $DEPLOYMENT_POLICY_STORE_NAME -csn1 $DEPLOYMENT_CRYPTSTORE_NAME -csn2 $DEPLOYED_CRYPTSTORE_NAME"
ALLSIMARG7="-npcr $NUM_PCR -pcrs $PCRSTR -tpm $TPM_DEVICE -seal $SEAL_STORE -quote $QUOTE_STORE -quote_cert $QUOTE_CERT_FILE"
ALLSIMARG8="-end_cert $END_CERT_FILE -end_chain $END_CERT_CHAIN_FILE -act_host $ACTIVATE_HOST -act_port $ACTIVATE_PORT"
ALLSIMARG9="-sev-dev $SEV_DEVICE -sev-mfn $SEV_MEASUREMENT_FILE_NAME -vmm-type $VMM_TYPE -build-vm $BUILD_VM -tcb $TCB_VER -migrate $MIGRATE_VAL -smt $SMT_VAL"
ALLSIMARG10="-kernel-mfn $VM_KERNEL_FILE_NAME -initram-mfn $VM_INITRAM_FILE_NAME -vm-cmd-line $VM_COMMAND_LINE -ovmf-loc $OVMF_LOCATION"
ALLSIMARG11="-cpu-type $CPU_TYPE -n-cpus $NVCPUS -cpu-model $CPU_MODEL -cpu-stepping $CPU_STEPPING -cpu-family $CPU_FAMILY -cpu-features $CPU_FEATURES"
ALLSIMARG12="-enable-log $ENABLE_DEBUG_LOG -log-name $DEBUG_LOG_NAME"

ALLARGS="$ALLSIMARG1 $ALLSIMARG2 $ALLSIMARG3 $ALLSIMARG4 $ALLSIMARG5 $ALLSIMARG6 $ALLSIMARG7 $ALLSIMARG8 $ALLSIMARG9 $ALLSIMARG10 $ALLSIMARG11 $ALLSIMARG12"

 
sleep 3

echo ""
echo "Running consolidated test with $ALLARGS"
echo ""


certify-deployed-machine.sh $ALLARGS
obtain-application-secrets.sh $ALLARGS

echo "Done: run-application.sh"
