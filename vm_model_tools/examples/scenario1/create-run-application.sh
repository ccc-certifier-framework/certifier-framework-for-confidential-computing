#!/bin/bash

# ############################################################################
# create-run-application.sh
# ############################################################################

echo "create-run-application.sh"

echo "#!/bin/bash" > run-application.sh
echo "" >> run-application.sh
echo "echo \"run-application.sh\"" >> run-application.sh

echo "" >> run-application.sh

echo "# ############################################################################" >> run-application.sh
echo "# run-application.sh" >> run-application.sh
echo "# ############################################################################" >> run-application.sh


# General
ENCLAVE_TYPE="sev-enclave"
DOMAIN_NAME="dom0"
POLICY_STORE_NAME="policy_store"
POLICY_CERT_FILE_NAME="/etc/policy_cert_file"
DATA_DIR="/home/certifier"
SYMMETRIC_ENCRYPTION_ALGORITHM="aes-256-gcm"
ASYMMETRIC_ENCRYPTION_ALGORITHM="rsa-2048"

CRYPTSTORE_NAME="cryptstore"
POLICY_SERVER_ADDRESS="localhost"
POLICY_SERVER_PORT="8123"


# Key client
KEY_SERVER_ADDRESS="localhost"
KEY_SERVER_PORT="8120"

VERSION=0
ACTION="retrieve"
CLIENT_IN_FILE="$DATA_DIR/cf_data/client.in"
CLIENT_OUT_FILE="$DATA_DIR/cf_data/client.out"


echo " " >> run-application.sh
echo " " >> run-application.sh
echo "sleep 3" >> run-application.sh
echo "" >> run-application.sh
echo "/usr/bin/vm_model_tools/src/cf_utility.exe \\" >> run-application.sh
echo "      --cf_utility_help=false \\" >> run-application.sh
echo "      --init_trust=true \\" >> run-application.sh
echo "      --enclave_type=\"$ENCLAVE_TYPE\" \\" >> run-application.sh
echo "      --policy_domain_name=\"$DOMAIN_NAME\" \\" >> run-application.sh
echo "      --policy_key_cert_file=\"$POLICY_CERT_FILE_NAME\" \\" >> run-application.sh
echo "      --policy_store_filename=\"$POLICY_STORE_NAME.$DOMAIN_NAME\" \\" >> run-application.sh
echo "      --encrypted_cryptstore_filename=\"$CRYPTSTORE_NAME.$DOMAIN_NAME\" \\" >> run-application.sh
echo "      --symmetric_key_algorithm=\"$SYMMETRIC_ENCRYPTION_ALGORITHM\" \\" >> run-application.sh
echo "      --public_key_algorithm=\"$ASYMMETRIC_ENCRYPTION_ALGORITHM\" \\" >> run-application.sh
echo "      --data_dir=\"$DATA_DIR/\" \\" >> run-application.sh
echo "      --certifier_service_URL=\"$POLICY_SERVER_ADDRESS\" \\" >> run-application.sh
echo "      --service_port=\"$POLICY_SERVER_PORT\"" >> run-application.sh

echo "" >> run-application.sh
echo "sleep 3" >> run-application.sh
echo "" >> run-application.sh

echo "\"echo Calling keyclient\"" >> run-application.sh
echo "" >> run-application.sh

echo "/usr/bin/vm_model_tools/src/cf_key_client.exe \\" >> run-application.sh
echo "      --policy_domain_name=\"$DOMAIN_NAME\" \\" >> run-application.sh
echo "      --enclave_type=\"$ENCLAVE_TYPE\" \\" >> run-application.sh
echo "      --policy_store_filename=\"$POLICY_STORE_NAME.$DOMAIN_NAME\" \\" >> run-application.sh
echo "      --policy_key_cert_file=\"$POLICY_CERT_FILE_NAME\" \\" >> run-application.sh
echo "      --data_dir=\"$DATA_DIR/\" \\" >> run-application.sh
echo "      --encrypted_cryptstore_filename=\"$CRYPTSTORE_NAME.$DOMAIN_NAME\" \\" >> run-application.sh
echo "      --resource_name=\"key-client-test-key\" \\" >> run-application.sh
echo "      --version=0 \\" >> run-application.sh
echo "      --input_format=\"raw\" \\" >> run-application.sh
echo "      --output_format=\"raw\" \ " >> run-application.sh
echo "      --input_file=\"$CLIENT_IN_FILE\" \\" >> run-application.sh
echo "      --output_file=\"$CLIENT_OUT_FILE\" \\" >> run-application.sh
echo "      --action=\"retrieve\" \\" >> run-application.sh
echo "      --key_server_url=\"$KEY_SERVER_ADDRESS\" \\" >> run-application.sh
echo "      --key_server_port=\"$KEY_SERVER_PORT"\" >> run-application.sh
echo "      --certifier_service_URL=\"$POLICY_SERVER_ADDRESS\" \\" >> run-application.sh
echo "      --service_port=\"$POLICY_SERVER_PORT\"" >> run-application.sh
echo " " >> run-application.sh
echo "echo \"Done: run-application.sh\"" >> run-application.sh

echo "Done: create-run-application.sh"
echo ""


