#!/bin/bash

# ############################################################################
# run-policy-server.sh
# ############################################################################

set -Eeuo pipefail
Me=$(basename "$0")

source ./arg-processing.inc

# This script runs the certifier service using the policy generated earlier
# (in the service directory).  It runs as an http service and waits for
# requests.

# ------------------------------------------------------------------------------------

function run-policy-server() {
  echo " "
  echo "run-policy-server"

  #if [[ $DEPLOYMENT_ENCLAVE_TYPE != "simulated-enclave" && $DEPLOYED_ENCLAVE_TYPE != "sev-enclave" ]] ; then
  #  echo "Unsupported enclave type: $DEPLOYED_ENCLAVE_TYPE"
  #  exit
  #fi

   export LD_LIBRARY_PATH=/usr/local/lib
   export LD_LIBRARY_PATH=$LD_LIBRARY_PATH:$CERTIFIER_ROOT/certifier_service/teelib
   export LD_LIBRARY_PATH=$LD_LIBRARY_PATH:$CERTIFIER_ROOT/certifier_service/graminelib
   export LD_LIBRARY_PATH=$LD_LIBRARY_PATH:$CERTIFIER_ROOT/certifier_service/isletlib
   export LD_LIBRARY_PATH=$LD_LIBRARY_PATH:$CERTIFIER_ROOT/certifier_service/oelib
   export LD_LIBRARY_PATH=$LD_LIBRARY_PATH:$CERTIFIER_ROOT/certifier_service/tpmlib
   echo $LD_LIBRARY_PATH
   sudo ldconfig

   pushd $EXAMPLE_DIR/service
     if [[ $VERBOSE -eq 1 ]]; then
       echo "$CERTIFIER_ROOT/certifier_service/simpleserver \
              --host="$POLICY_SERVER_ADDRESS" \
              --policy_key_file=$POLICY_KEY_FILE_NAME \
              --policy_cert_file=$POLICY_CERT_FILE_NAME \
              --policyFile=$POLICY_FILE_NAME \
              --readPolicy=true > cert.out &"
       $CERTIFIER_ROOT/certifier_service/simpleserver \
            --host="$POLICY_SERVER_ADDRESS" \
            --policy_key_file=$POLICY_KEY_FILE_NAME \
            --policy_cert_file=$POLICY_CERT_FILE_NAME \
            --policyFile=$POLICY_FILE_NAME \
            --readPolicy=true > certout.txt &
     else
       $CERTIFIER_ROOT/certifier_service/simpleserver \
            --host="$POLICY_SERVER_ADDRESS" \
            --policy_key_file=$POLICY_KEY_FILE_NAME \
            --policy_cert_file=$POLICY_CERT_FILE_NAME \
            --policyFile=$POLICY_FILE_NAME \
            --readPolicy=true &
     fi
  popd

  sleep 3
}

echo "Processing arguments"
process-args
echo "Arguments processed"
echo "running policy server"
run-policy-server
echo "policy server running"

# --------------------------------------------------------------------------------

