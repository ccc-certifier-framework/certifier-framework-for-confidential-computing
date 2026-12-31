#!/bin/bash

# ############################################################################
# run-test-scenario1.sh: Run entire scenario 1 test
# ############################################################################

set -Eeuo pipefail
Me=$(basename "$0")

source ./arg-processing.inc

# This script calls a number of subordinate scripts to build the certifier, utilities
# and vm_model_tools and applications as well as the simulated-enclave and sev
# simulator.  It then generates keys and policy to run the "scenario1" example,
# which distributes symmetric keys from a deployment environment to a deployed
# environment.  It is a "one step" end-to-end test for scenario1.
#
# Throughout this example, $CERTIFIER_ROOT is the directory the certifier was cloned into,
# ~/src/github.com/ccc-certifier-framework/certifier-framework-for-confidential-computing in
# this case.
# $EXAMPLE_DIR is the application directory for the test,
#    $CERTIFIER_ROOT/vm_model_tools/examples/scenario1 in this case.
#
# This script and the subscripts it calls employ a number of parameters that affect the
# processing, for example, specifying the deployment and deployed enclave and
# environments.  The arguments are set below and the file "./arg-processing.inc"
# processes the arguments fot this script and all the subscripts.   Each subscript
# corresponds to a well encapsulated step of the "Certifier Tao."
#
# For out example,
# 	$EXAMPLE_DIR will contain the policy and cryptstore for the deployment and
# 	deployed environment.
# 	The $EXAMPLE_DIR/provisioning directory contains all the files generated for
# 	the test.
# 	The $EXAMPLE_DIR/service directory contains all the files required for
# 	the certifier sevice.
# 	The $EXAMPLE_DIR/cf_data directory contains all the application data for
# 	the application.

# -----------------------------------------------------------------------------------

echo "Processing arguments"
process-args
#print-variables
echo "Arguments processed"

ALLARGS=""
ALLSIMARG1="-tt $TEST_TYPE -pn scenario1-test -dn dom0 -clean $CLEAN -loud $VERBOSE -just_compile $COMPILE_ONLY"
ALLSIMARG2="-dd $DATA_DIR -ccf $COMPILE_CF -bss $BUILD_SEV_SIMULATOR -pkn $POLICY_KEY_FILE_NAME"
ALLSIMARG3="-pkn policy_key_file -cfn policy_cert_file -psn policy_store -csn cryptstore -remote-vm $REMOTE_VM"
ALLSIMARG4="-pfn $POLICY_FILE_NAME -psa $POLICY_SERVER_ADDRESS -ksa $KEY_SERVER_ADDRESS -vmn $VM_NAME "
ALLSIMARG5="-et1 $DEPLOYMENT_ENCLAVE_TYPE -et2 $DEPLOYED_ENCLAVE_TYPE -tpm-mfn $TPM_MEASUREMENT_FILE_NAME"
ALLSIMARG6="-psn1 $DEPLOYMENT_POLICY_STORE_NAME -psn2 "$DEPLOYED_POLICY_STORE_NAME" -csn1 $DEPLOYMENT_CRYPTSTORE_NAME -csn2 $DEPLOYED_CRYPTSTORE_NAME"
ALLSIMARG7="-npcr $NUM_PCR -pcrs $PCRSTR -tpm $TPM_DEVICE -seal $SEAL_STORE -quote $QUOTE_STORE -quote_cert $QUOTE_CERT_FILE"
ALLSIMARG8="-end_cert $END_CERT_FILE -end_chain $END_CERT_CHAIN_FILE -act_host $ACTIVATE_HOST -act_port $ACTIVATE_PORT"
ALLSIMARG9="-sev-dev $SEV_DEVICE -sev-mfn $SEV_MEASUREMENT_FILE_NAME -vmm-type $VMM_TYPE -build-vm $BUILD_VM -tcb $TCB_VER -migrate $MIGRATE_VAL -smt $SMT_VAL"
ALLSIMARG10="-kernel-mfn $VM_KERNEL_FILE_NAME -initram-mfn $VM_INITRAM_FILE_NAME -vm-cmd-line $VM_COMMAND_LINE -ovmf-loc $OVMF_LOCATION"
ALLSIMARG11="-cpu-type $CPU_TYPE -n-cpus $NVCPUS -cpu-model $CPU_MODEL -cpu-stepping $CPU_STEPPING -cpu-family $CPU_FAMILY -cpu-features $CPU_FEATURES"
ALLSIMARG12="-vm-cmd-line $VM_COMMAND_LINE -enable-log $ENABLE_DEBUG_LOG -log-name $DEBUG_LOG_NAME -execute-dir $EXECUTE_DIR"

ALLARGS="$ALLSIMARG1 $ALLSIMARG2 $ALLSIMARG3 $ALLSIMARG4 $ALLSIMARG5 $ALLSIMARG6 $ALLSIMARG7 $ALLSIMARG8 $ALLSIMARG9 $ALLSIMARG10 $ALLSIMARG11 $ALLSIMARG12"

echo "$ALLARGS" > run-test-arg-list.txt

# -----------------------------------------------------------------------------------

function do-fresh() {
  echo " "
  echo "do-fresh"

  pushd $EXAMPLE_DIR
    if [[ -e "$POLICY_STORE_NAME" ]] ; then
      rm $POLICY_STORE_NAME
    fi
    if [[ -e "$CRYPTSTORE_NAME" ]] ; then
      rm $CRYPTSTORE_NAME
    fi
  popd

  echo "Done"
  exit
}

function do-run-simulated() {
	echo " "
	echo " "
}

function do-run-real() {
	echo " "
	echo "TODO"
	echo " "
}


# ----------------------------------------------------------------------------------------------------------------------------

echo ""
echo "Running consolidated test with $ALLARGS"
echo ""

if [[ ! -v CERTIFIER_ROOT ]] ; then
  echo "Warning CERTIFIER_ROOT not defined yet"
  pushd ../../..
    CERTIFIER_ROOT=$(pwd)
  popd
fi
if [[ ! -v EXAMPLE_DIR ]] ; then
    EXAMPLE_DIR=$CERTIFIER_ROOT/vm_model_tools/examples/scenario1
fi

if [[ $TEST_TYPE == "real" && $BUILD_VM -eq 1 ]]; then
  echo "WARNING: real sev test does not build a VM yet"
fi

if [[ ! -e "$EXAMPLE_DIR/provisioning" ]] ; then
  mkdir $EXAMPLE_DIR/provisioning
fi
if [[ ! -e "$EXAMPLE_DIR/service" ]] ; then
  mkdir $EXAMPLE_DIR/service
fi
if [[ ! -e "$EXAMPLE_DIR/cf_data" ]] ; then
  mkdir $EXAMPLE_DIR/cf_data
fi

if [[ $COMPILE_CF -eq 1 ]]; then
	echo ""
	echo "build-certifier.sh"
	echo ""
	./build-certifier.sh $ALLARGS		# working
fi

if [[ $COMPILE_ONLY -eq 1 ]]; then
	echo "Just compiling, you can now call with -ccf 0"
	exit
fi

echo ""
echo "build-sev-sim.sh"
./build-sev-sim.sh $ALLARGS			# working
if [[ $PROVISION_KEYS -eq 1 ]]; then
	echo ""
	echo "provision-keys.sh"
	echo ""
	./provision-keys.sh $ALLARGS		# working
fi

if [[ BUILD_VM = 1 ]]; then
  echo ""
  echo "build-vm.sh"
  ./build-vm.sh $ALLARGS				# working
fi

TA="$ALLARGS -op measure"

echo ""
echo "measure-programs.sh"
echo ""
./measure-programs.sh $TA			# working

echo ""
echo "measure-vm-programs.sh"
./measure-vm-programs.sh $TA			# working

if [[ $DEPLOYED_ENCLAVE_TYPE == "tpm-enclave" ]]; then
  echo ""
  echo "tpm enclave"
  ./build-activation-policy.sh $ALLARGS
  cp ./provisioning/$END_CERT_CHAIN_FILE ./cf_data
  cp ./provisioning/$END_CERT_CHAIN_FILE .
  ./run-first-pass.sh $ALLARGS
  cp $QUOTE_CERT_FILE ./cf_data
fi

echo ""
echo "build-policy.sh"
./build-policy.sh $ALLARGS			# working

if [[ $TEST_TYPE == "real" ]]; then
  if [[ $BUILD_VM -eq  1 ]]; then
    echo "Real snp platforms are not yet being built from scratch"
    exit
  fi
fi

echo ""
echo "copy-files.sh"
./copy-files.sh $ALLARGS			# working

echo ""

if [[ $BUILD_VM -eq  1 ]]; then
  echo "copy-vm-files.sh"
  ./copy-vm-files.sh $ALLARGS			# working
fi

echo ""
echo "run-policy-server.sh"
./run-policy-server.sh $ALLARGS			# working

echo ""
echo "certify-deployment-machine.sh"
TA="$ALLARGS -op run"
./certify-deployment-machine.sh $TA		# working
# The following command is actually redundant in the simulated
#   environment

echo ""
echo "run-deployment-keyserver.sh"
./run-deployment-keyserver.sh $ALLARGS         	# working

if [[ $REMOTE_VM -eq 0 ]]; then
  echo ""
  echo "Local test"

  echo ""
  echo "certify-deployed-machine.sh"
  ./certify-deployed-machine.sh $TA		# working

  echo "generate-and-store-secret-for-deployment.sh"
  ./generate-and-store-secret-for-deployment.sh $ALLARGS # working

  echo ""
  echo "obtain-application-secrets.sh"
  ./obtain-application-secrets.sh $ALLARGS	#working

  echo ""
  echo "cleanup.sh"
  ./cleanup.sh $ALLARGS				# working
else
  echo "Start the VM you built under KVM to complete the test"
fi

echo ""
echo "Consolidated test complete"
echo ""

# --------------------------------------------------------------------------------

