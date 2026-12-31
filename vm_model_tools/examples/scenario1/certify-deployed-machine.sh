#!/bin/bash

# ############################################################################
# certify-deployed-machine.sh  Script to certify machine
# ############################################################################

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

# This script calls the certifier service to certify the deployed
# environment.  In the case of the simulated sev, the thing certified
# is the predefined measurement in the simulator.  If the deployed environment
# is an real VM, # it would certify a VM based on the VM measurement.
# As for the deployment environemnt, the client here generates a public private keypair
# (stored in the deployed policy store) called its authentication key pair.
# A successful # certification results in "Admissions certificate" which is stored in both
# the policy store and keystore.  Both the private key and the Admissions
# Certificate are used to open and authenticated secure channel to other
# certified environments in this security domain.

# ------------------------------------------------------------------------------


if [[ $ENABLE_DEBUG_LOG -eq 1 ]] ; then

echo "" >> $DEBUG_LOG_NAME
echo "certify-deployed-machine.sh" >> $DEBUG_LOG_NAME

echo "Processing arguments" >> $DEBUG_LOG_NAME
process-args
print-variables
echo "Arguments processed" >> $DEBUG_LOG_NAME

echo " " >> $DEBUG_LOG_NAME
echo "Running to certify deployed machine" >> $DEBUG_LOG_NAME
echo "$EXECUTE_DIR/cf_utility.exe \
        --cf_utility_help=false \
        --init_trust=true \
        --print_cryptstore=true \
        --enclave_type=$DEPLOYED_ENCLAVE_TYPE \
        --policy_domain_name=$DOMAIN_NAME \
        --policy_key_cert_file=$POLICY_CERT_FILE_NAME \
        --policy_store_filename=$DEPLOYED_POLICY_STORE_NAME \
        --encrypted_cryptstore_filename=$DEPLOYED_CRYPTSTORE_NAME \
        --symmetric_key_algorithm=$SYMMETRIC_ENCRYPTION_ALGORITHM \
        --public_key_algorithm=$ASYMMETRIC_ENCRYPTION_ALGORITHM \
        --data_dir="$EXAMPLE_DIR/" \
        --certifier_service_URL=$POLICY_SERVER_ADDRESS \
        --service_port=$POLICY_SERVER_PORT " --print_level=1 \
	--trust_anchors=$EXAMPLE_DIR/cf_data/my_certs \
        --tpm_device="$TPM_DEVICE" \
	--endorsement_cert_file_name="ekchain.bin" \
        --seal_hierarchy_file_name="$SEAL_STORE" \
        --quote_hierarchy_file_name="$QUOTE_STORE" >> $DEBUG_LOG_NAME
echo " " >> $DEBUG_LOG_NAME
$EXECUTE_DIR/cf_utility.exe \
      --cf_utility_help=false \
      --init_trust=true \
      --print_cryptstore=true \
      --enclave_type=$DEPLOYED_ENCLAVE_TYPE \
      --policy_domain_name=$DOMAIN_NAME \
      --policy_key_cert_file=$POLICY_CERT_FILE_NAME \
      --policy_store_filename=$DEPLOYED_POLICY_STORE_NAME \
      --encrypted_cryptstore_filename=$DEPLOYED_CRYPTSTORE_NAME \
      --symmetric_key_algorithm=$SYMMETRIC_ENCRYPTION_ALGORITHM \
      --public_key_algorithm=$ASYMMETRIC_ENCRYPTION_ALGORITHM \
      --data_dir="$EXAMPLE_DIR/" \
      --certifier_service_URL=$POLICY_SERVER_ADDRESS \
      --service_port=$POLICY_SERVER_PORT --print_level=1 \
      --tpm_device="$TPM_DEVICE" \
      --seal_hierarchy_file_name="$SEAL_STORE" \
      --quote_hierarchy_file_name="$QUOTE_STORE" >> $DEBUG_LOG_NAME

sleep 3

echo " " >> $DEBUG_LOG_NAME
echo "Checking store recovery" >> $DEBUG_LOG_NAME
echo "$EXECUTE_DIR/cf_utility.exe \
        --cf_utility_help=false \
        --init_trust=false \
        --generate_symmetric_key=true \
	--keyname=primary-store-encryption-key \
        --enclave_type=$DEPLOYED_ENCLAVE_TYPE \
        --policy_domain_name=$DOMAIN_NAME \
        --policy_key_cert_file=$POLICY_CERT_FILE_NAME \
        --policy_store_filename=$POLICY_STORE_NAME \
        --encrypted_cryptstore_filename=$CRYPTSTORE_NAME \
        --symmetric_key_algorithm=$SYMMETRIC_ENCRYPTION_ALGORITHM \
        --public_key_algorithm=$ASYMMETRIC_ENCRYPTION_ALGORITHM \
        --data_dir="$EXAMPLE_DIR/" \
        --certifier_service_URL=$POLICY_SERVER_ADDRESS \
        --service_port=$POLICY_SERVER_PORT --print_level=1" \
        --tpm_device="$TPM_DEVICE" \
        --seal_hierarchy_file_name="$SEAL_STORE" \
        --quote_hierarchy_file_name="$QUOTE_STORE" >> $DEBUG_LOG_NAME
echo " Alternatively add \
	--trust_anchors=$EXAMPLE_DIR/cf_data/my_certs" >> $DEBUG_LOG_NAME
echo "deployed machine certified" >> $DEBUG_LOG_NAME

else

echo ""
echo "certify-deployed-machine.sh"
echo "Processing arguments"
process-args
echo "Arguments processed"
echo " "
echo "Running to certify deployed machine"
echo "$EXECUTE_DIR/cf_utility.exe \
        --cf_utility_help=false \
        --init_trust=true \
        --print_cryptstore=true \
        --enclave_type=$DEPLOYED_ENCLAVE_TYPE \
        --policy_domain_name=$DOMAIN_NAME \
        --policy_key_cert_file=$POLICY_CERT_FILE_NAME \
        --policy_store_filename=$POLICY_STORE_NAME \
        --encrypted_cryptstore_filename=$CRYPTSTORE_NAME \
        --symmetric_key_algorithm=$SYMMETRIC_ENCRYPTION_ALGORITHM \
        --public_key_algorithm=$ASYMMETRIC_ENCRYPTION_ALGORITHM \
        --data_dir="$EXAMPLE_DIR/" \
        --certifier_service_URL=$POLICY_SERVER_ADDRESS \
        --service_port=$POLICY_SERVER_PORT " --print_level=1 \
        --trust_anchors=$EXAMPLE_DIR/cf_data/my_certs \
        --tpm_device="$TPM_DEVICE" \
        --endorsement_cert_file_name="ekchain.bin" \
        --seal_hierarchy_file_name="$SEAL_STORE" \
        --quote_hierarchy_file_name="$QUOTE_STORE"
echo " "
$EXECUTE_DIR/cf_utility.exe \
      --cf_utility_help=false \
      --init_trust=true \
      --print_cryptstore=true \
      --enclave_type=$DEPLOYED_ENCLAVE_TYPE \
      --policy_domain_name=$DOMAIN_NAME \
      --policy_key_cert_file=$POLICY_CERT_FILE_NAME \
      --policy_store_filename=$DEPLOYED_POLICY_STORE_NAME \
      --encrypted_cryptstore_filename=$DEPLOYED_CRYPTSTORE_NAME \
      --symmetric_key_algorithm=$SYMMETRIC_ENCRYPTION_ALGORITHM \
      --public_key_algorithm=$ASYMMETRIC_ENCRYPTION_ALGORITHM \
      --data_dir="$EXAMPLE_DIR/" \
      --certifier_service_URL=$POLICY_SERVER_ADDRESS \
      --service_port=$POLICY_SERVER_PORT --print_level=1 \
      --tpm_device="$TPM_DEVICE" \
      --seal_hierarchy_file_name="$SEAL_STORE" \
      --quote_hierarchy_file_name="$QUOTE_STORE"

sleep 3

fi

# --------------------------------------------------------------------------------

