#!/bin/bash
set -Eeuo pipefail
Me=$(basename "$0")

ARG_SIZE="$#"
arg_string=$*

if [[ $ARG_SIZE -eq 1  && ! -e "$SCRIPT_DIR"  ]]; then
  SCRIPT_DIR="$arg_string"
else
  SCRIPT_DIR="."
fi

source "$SCRIPT_DIR/arg-processing.inc"


# ############################################################################
# run-vm-application.sh for vm-test
# ############################################################################

ENABLE_DEBUG_LOG=1
DATA_DIR="/home/certifier"
DEBUG_LOG_NAME="$DATA_DIR""app-debug.log"

echo "run-vm-application.sh" >  $DEBUG_LOG_NAME
date >> $DEBUG_LOG_NAME
echo "" >> $DEBUG_LOG_NAME

DOMAIN_NAME="dom0"
POLICY_KEY_FILE_NAME="policy_key_file"
POLICY_CERT_FILE_NAME="policy_cert_file"
POLICY_STORE_NAME="policy_store"
CRYPTSTORE_NAME="cryptstore"
SYMMETRIC_ENCRYPTION_ALGORITHM="aes-256-gcm"
ASYMMETRIC_ENCRYPTION_ALGORITHM="rsa-2048"
BUILD_SEV_SIMULATOR=0
COMPILE_CF=0
PROVISION_KEYS=0
POLICY_FILE_NAME="policy.bin"
CLEAN=0
VERBOSE=1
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
COMPILE_ONLY=1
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
TCB_VER=0x03000000000008115
MIGRATE_VAL="no"
SMT_VAL="no"

EXECUTE_DIR="/usr/bin"
VM_NAME="vm-model-test-vm"
BUILD_VM=0
REMOTE_VM=1
TEST_TYPE="real"
POLICY_SERVER_ADDRESS="localhost"       # put host address here
POLICY_SERVER_PORT="8123"
KEY_SERVER_ADDRESS="localhost"          # put host address here
KEY_SERVER_PORT="8120"
DEPLOYMENT_ENCLAVE_TYPE="sev-enclave"     # put vm enclave type here
DEPLOYED_ENCLAVE_TYPE="sev-enclave"     # put vm enclave type here
SEV_DEVICE="/dev/sev-guest"

DEPLOYMENT_POLICY_STORE_NAME="$POLICY_STORE_NAME.$DOMAIN_NAME.deployment"
DEPLOYED_POLICY_STORE_NAME="$POLICY_STORE_NAME.$DOMAIN_NAME.deployed"
DEPLOYMENT_CRYPTSTORE_NAME="$CRYPTSTORE_NAME.$DOMAIN_NAME.deployment"
DEPLOYED_CRYPTSTORE_NAME="$CRYPTSTORE_NAME.$DOMAIN_NAME.deployed"

ALLARGS=""
ALLSIMARG1="-tt $TEST_TYPE -pn $PROGRAM_NAME -dn $DOMAIN_NAME -clean $CLEAN -loud $VERBOSE -just_compile $COMPILE_ONLY"
ALLSIMARG2="-dd $DATA_DIR -ccf $COMPILE_CF -bss 0 -pkn $POLICY_KEY_FILE_NAME"
ALLSIMARG3="-pkn $POLICY_KEY_FILE_NAME -cfn $POLICY_CERT_FILE_NAME -psn $POLICY_STORE_NAME -csn $CRYPTSTORE_NAME"
ALLSIMARG4="-pfn $POLICY_FILE_NAME -psa $POLICY_SERVER_ADDRESS -ksa $KEY_SERVER_ADDRESS -remote-vm $REMOTE_VM"
ALLSIMARG5="-vmn $VM_NAME -et1 $DEPLOYMENT_ENCLAVE_TYPE -et2 $DEPLOYED_ENCLAVE_TYPE -tpm-mfn $TPM_MEASUREMENT_FILE_NAME"
ALLSIMARG6="-psn1 $DEPLOYMENT_POLICY_STORE_NAME -csn1 $DEPLOYMENT_CRYPTSTORE_NAME -psn2 $DEPLOYED_POLICY_STORE_NAME -csn2 $DEPLOYED_CRYPTSTORE_NAME"
ALLSIMARG7="-npcr $NUM_PCR -pcrs $PCRSTR -tpm $TPM_DEVICE -seal $SEAL_STORE -quote $QUOTE_STORE -quote_cert $QUOTE_CERT_FILE"
ALLSIMARG8="-end_cert $END_CERT_FILE -end_chain $END_CERT_CHAIN_FILE -act_host $ACTIVATE_HOST -act_port $ACTIVATE_PORT"
ALLSIMARG9="-sev-dev $SEV_DEVICE -sev-mfn $SEV_MEASUREMENT_FILE_NAME -vmm-type $VMM_TYPE -build-vm $BUILD_VM -tcb $TCB_VER -migrate $MIGRATE_VAL -smt $SMT_VAL"
ALLSIMARG10="-kernel-mfn $VM_KERNEL_FILE_NAME -initram-mfn $VM_INITRAM_FILE_NAME -vm-cmd-line $VM_COMMAND_LINE -ovmf-loc $OVMF_LOCATION"
ALLSIMARG11="-cpu-type $CPU_TYPE -n-cpus $NVCPUS -cpu-model $CPU_MODEL -cpu-stepping $CPU_STEPPING -cpu-family $CPU_FAMILY -cpu-features $CPU_FEATURES"
ALLSIMARG12="-enable-log $ENABLE_DEBUG_LOG -log-name $DEBUG_LOG_NAME -execute-dir $EXECUTE_DIR"

ALLARGS="$ALLSIMARG1 $ALLSIMARG2 $ALLSIMARG3 $ALLSIMARG4 $ALLSIMARG5 $ALLSIMARG6 $ALLSIMARG7 $ALLSIMARG8 $ALLSIMARG9 $ALLSIMARG10 $ALLSIMARG11 $ALLSIMARG12"


echo "" >> $DEBUG_LOG_NAME
echo "Running consolidated test with $ALLARGS" >> $DEBUG_LOG_NAME
echo "" >> $DEBUG_LOG_NAME

# sleep 3
echo "" >> $DEBUG_LOG_NAME
echo "$SCRIPT_DIR/certify-deployed-machine.sh $ALLARGS" >> $DEBUG_LOG_NAME
#$SCRIPT_DIR/certify-deployed-machine.sh $ALLARGS >> $DEBUG_LOG_NAME

# sleep 2
echo "" >> $DEBUG_LOG_NAME
echo "$SCRIPT_DIR/obtain-application-secrets.sh $ALLARGS" >> $DEBUG_LOG_NAME
#$SCRIPT_DIR/obtain-application-secrets.sh $ALLARGS >> $DEBUG_LOG_NAME

echo "" >> $DEBUG_LOG_NAME
echo "Done: run-vm-application.sh" >> $DEBUG_LOG_NAME
