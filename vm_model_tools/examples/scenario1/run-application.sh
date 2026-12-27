#!/bin/bash

echo "run-application.sh"

# ############################################################################
# run-application.sh
# ############################################################################
 
 
sleep 3

/usr/bin/vm_model_tools/src/cf_utility.exe \
      --cf_utility_help=false \
      --init_trust=true \
      --enclave_type="sev-enclave" \
      --policy_domain_name="dom0" \
      --policy_key_cert_file="/etc/policy_cert_file" \
      --policy_store_filename="policy_store.dom0" \
      --encrypted_cryptstore_filename="cryptstore.dom0" \
      --symmetric_key_algorithm="aes-256-gcm" \
      --public_key_algorithm="rsa-2048" \
      --data_dir="/home/certifier/" \
      --certifier_service_URL="localhost" \
      --service_port="8123"

sleep 3

"echo Calling keyclient"

/usr/bin/vm_model_tools/src/cf_key_client.exe \
      --policy_domain_name="dom0" \
      --enclave_type="sev-enclave" \
      --policy_store_filename="policy_store.dom0" \
      --policy_key_cert_file="/etc/policy_cert_file" \
      --data_dir="/home/certifier/" \
      --encrypted_cryptstore_filename="cryptstore.dom0" \
      --resource_name="key-client-test-key" \
      --version=0 \
      --input_format="raw" \
      --output_format="raw" \ 
      --input_file="/home/certifier/cf_data/client.in" \
      --output_file="/home/certifier/cf_data/client.out" \
      --action="retrieve" \
      --key_server_url="localhost" \
      --key_server_port="8120"
      --certifier_service_URL="localhost" \
      --service_port="8123"
 
echo "Done: run-application.sh"
