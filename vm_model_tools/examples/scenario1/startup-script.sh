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

# Later do the key provisioning test after starting the certifier on the
# deployment machine.
# We have to set the variables (get domain name from etc/domains):
$ALLARGS="-tt real -bss 0 -ccf 0 -loud 1 -dn dom0 - op run " \
   "-pn cf-utility -pk 1 -et1 'simulated-enclave' -et2 'sev-enclave' "

#  Make sure POLICY_SERVER_IP, POLICY_SERVER_PORT, KEY_SERVER_ADDRESS,
#  and KEY_SERVER_PORT are set.  First entry in response to following
#  on the host is ip address.
#    hostname -I

# ############################################################################

# Get certified

set -Eeuo pipefail
Me=$(basename "$0")

source ./arg-processing.inc


echo ""
echo "certify-deployed-machine.sh"

echo "Processing arguments"
process-args
echo "Arguments processed"
echo " "

echo "Running to certify deployed machine"
echo "$CERTIFIER_ROOT/vm_model_tools/src/cf_utility.exe \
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
        --quote_hierarchy_file_name="$QUOTE_STORE" \
        --certifier_service_URL=$POLICY_SERVER_IP \
        --service_port=$POLICY_SERVER_PORT
echo " "
$CERTIFIER_ROOT/vm_model_tools/src/cf_utility.exe \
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
      --quote_hierarchy_file_name="$QUOTE_STORE" \
      --certifier_service_URL=$POLICY_SERVER_IP \
      --service_port=$POLICY_SERVER_PORT

sleep 3

echo "deployed machine certified"

echo ""
echo "obtain-application-secrets.sh"

CLIENT_IN_FILE="./cf_data/client.in"
CLIENT_OUT_FILE="./cf_data/client.out"

echo ""
echo "Calling keyclient"
$CERTIFIER_ROOT/vm_model_tools/src/cf_key_client.exe \
    --policy_domain_name=$DOMAIN_NAME \
    --encrypted_cryptstore_filename=$DEPLOYED_CRYPTSTORE_NAME \
    --enclave_type=$DEPLOYED_ENCLAVE_TYPE \
    --policy_store_filename=$DEPLOYED_POLICY_STORE_NAME \
    --policy_key_cert_file=$POLICY_CERT_FILE_NAME \
    --data_dir="$DATA_DIR" \
    --resource_name=key-client-test-key \
    --version=0 \
    --input_format=raw \
    --output_format=raw \
    --input_file=$CLIENT_IN_FILE \
    --output_file=$CLIENT_OUT_FILE \
    --action=retrieve \
    --key_server_url=$KEY_SERVER_ADDRESS \
    --key_server_port=$KEY_SERVER_PORT \
    --tpm_device="$TPM_DEVICE" \
    --seal_hierarchy_file_name="$SEAL_STORE" \
    --quote_hierarchy_file_name="$QUOTE_STORE"

sleep 3

echo "key retrieved"
echo ""

