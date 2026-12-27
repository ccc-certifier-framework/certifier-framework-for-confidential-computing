#!/bin/bash
set -Eeuo pipefail
Me=$(basename "$0")

source ./arg-processing.inc


# ############################################################################
# run-vm-application.sh for vm-test
# ############################################################################

ENABLE_DEBUG_LOG=1
DEBUG_LOG_NAME="app-debug.log"

echo "run-vm-application.sh" > $DEBUG_LOG_NAME
date >> $DEBUG_LOG_NAME
echo "" >> $DEBUG_LOG_NAME

echo "Processing arguments" >> $DEBUG_LOG_NAME
process-args
echo "Arguments processed" >> $DEBUG_LOG_NAME

# Change arguments for vm run

TEST_TYPE="real"

DOMAIN_NAME="dom0"
POLICY_CERT_FILE_NAME="/etc/policy_cert_file"
POLICY_STORE_NAME="policy_store"
CRYPTSTORE_NAME="cryptstore"
PROGRAM_NAME="vm-model-test"
DATA_DIR="/home/certifier/"
VM_NAME="vm-model-test-vm"

COMPILE_ONLY=0
COMPILE_CF=0
PROVISION_KEYS=0
CLEAN=0
VERBOSE=1
BUILD_VM=0
REMOTE_VM=1

POLICY_SERVER_ADDRESS="localhost"       # put host address here
POLICY_SERVER_PORT="8123"
KEY_SERVER_ADDRESS="localhost"          # put host address here
KEY_SERVER_PORT="8120"
DEPLOYED_ENCLAVE_TYPE="sev-enclave"     # put vm enclave type here
SEV_DEVICE="/dev/sev-guest"

ENABLE_DEBUG_LOG=1
DEBUG_LOG_NAME="app-debug.log"


ALLARGS=""
ALLSIMARG1="-tt $TEST_TYPE -pn $PROGRAM_NAME -dn $DOMAIN_NAME -clean $CLEAN -loud $VERBOSE -just_compile $COMPILE_ONLY"
ALLSIMARG2="-dd $DATA_DIR -ccf $COMPILE_CF -bss $BUILD_SEV_SIMULATOR -pkn $POLICY_KEY_FILE_NAME"
ALLSIMARG3="-pkn $POLICY_KEY_FILE_NAME -cfn $POLICY_CERT_FILE_NAME -psn $POLICY_STORE_NAME -csn $CRYPSTORE_NAME"
ALLSIMARG4="-pfn $POLICY_FILE_NAME -psa $POLICY_SERVER_ADDRESS -ksa $KEY_SERVER_ADDRESS -remote-vm $REMOTE_VM"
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

echo "" >> $DEBUG_LOG_NAME
echo "Running consolidated test with $ALLARGS" >> $DEBUG_LOG_NAME
echo "" >> $DEBUG_LOG_NAME

certify-deployed-machine.sh $ALLARGS >> $DEBUG_LOG_NAME
sleep 2
obtain-application-secrets.sh $ALLARGS >> $DEBUG_LOG_NAME

echo "Done: run-vm-application.sh" >> $DEBUG_LOG_NAME
