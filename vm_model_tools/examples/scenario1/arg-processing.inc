
# ------------------------------------------------------------------------------------

# Argument proccessing
ARG_SIZE="$#"

if [[ ${CERTIFIER_ROOT+x} ]]; then
        echo "CERTIFIER_ROOT already set"
else
        echo "setting CERTIFIER_ROOT"
        pushd ../../.. > /dev/null
        CERTIFIER_ROOT=$(pwd) > /dev/null
        popd > /dev/null
fi

if [[ ${EXAMPLE_DIR+x} ]]; then
        echo "EXAMPLE_DIR already set"
else
        echo "setting EXAMPLE_DIR"
        EXAMPLE_DIR=$(pwd) > /dev/null
fi

#echo ""
#echo "Starting"

# Variables to find
#       Variable NAME                           Flag            Values
#       POLICY_KEY_FILE_NAME                    -pkn            name
#       POLICY_CERT_FILE_NAME                   -cfn            name
#       POLICY_STORE_NAME                       -psn            name
#       CRYPTSTORE_NAME                         -csn            name
#       DOMAIN_NAME                             -dn             name
#       DATA_DIR                                -dd             directory
#       SYMMETRIC_ENCRYPTION_ALGORITHM          -sea            alg name (see certifier)
#       ASYMMETRIC_ENCRYPTION_ALGORITHM         -aen            alg name (see certifier)
#       PROGRAM_NAME                            -pn             name
#       VM_NAME                                 -vmn            name
#       TEST_TYPE                               -tt             simulated/real
#       BUILD_SEV_SIMULATOR                     -bss            1 or 0
#       COMPILE_CF                              -ccf            1 or 0
#       POLICY_FILE_NAME                        -pfn            name
#       POLICY_SERVER_ADDRESS                   -psa            ip address or localhost
#       POLICY_SERVER_PORT                      -psp            port number
#       KEY_SERVER_ADDRESS                      -ksa            ip address or localhost
#       KEY_SERVER_PORT                         -ksp            port number
#       OPERATION                               -op             name
#       CLEAN                                   -clean          0/1
#       VERBOSE                                 -loud           0/1
#       DEPLOYMENT_ENCLAVE_TYPE                 -et1            enclave types
#       DEPLOYED_ENCLAVE_TYPE                   -et2            enclave types
#       DEPLOYMENT_POLICY_STORE_NAME            -psn1           deployment policy file name
#       DEPLOYED_POLICY_STORE_NAME              -psn2           deployed policy store name
#       DEPLOYMENT_CRYPTSTORE_NAME              -csn1           deployment cryptstore name
#       DEPLOYED_CRYPTSTORE_NAME                -csn2           deployed cryptstore name
#       NUM_PCR                                 -npcr           1
#       PCRSTR                                  -pcrs           "7"
#       TPM_DEVICE                              -tpm            "/dev/tpm0"
#       SEAL_STORE                              -seal           "seal_hierarchy.bin"
#       QUOTE_STORE                             -quote          "quote_hierarchy.bin"
#       QUOTE_CERT_FILE                         -quote_cert     "./quote_cert.crt"
#       END_CERT_FILE                           -end_cert       ""
#       END_CERT_CHAIN_FILE                     -end_chain      ""
#       ACTIVATE_HOST                           -act_host       localhost
#       ACTIVATE_PORT                           -act_port       8130
#       COMPILE_ONLY                            -just-compile   0

#       TPM_MEASUREMENT_FILE_NAME         -tpm-mfn        tpm measurement file name
#       SEV_DEVICE                        -sev-dev        sev device
#       SEV_MEASUREMENT_FILE_NAME         -sev-mfn        sev measurement file name
#       VM_KERNEL_FILE_NAME               -kernel-mfn     linux file name
#       VM_INITRAM_FILE_NAME              -initram-mfn    initram file name
#       VM_COMMAND_LINE                   -vm-cmd         vm command line

#       CPU TYPE                          -cpu-type       cpu type
#       NVCPUS                            -n-cpus         number of cpus
#       CPU_MODEL                         -cpu-model      cpu model
#       CPU_STEPPING                      -cpu-stepping   cpu stepping
#       CPU_FAMILY                        -cpu-family     cpu family
#       CPU_FEATURES                      -cpu-feat       cpu features
#       VMM_TYPE                          -vmm-type       VMM type
#       OVMF_LOCATION                     -ovmf-loc       ovmf file
#       BUILD_VM                          -build-vm       Build VM
#       TCB_VER                           -tcb            TCB version for sev
#       REMOTE_VM                         -remote-vm      Remote VM test

#       ENABLE_DEBUG_LOG                  -enable-log     Enable debug log
#       DEBUG_LOG_NAME                    -log-name       Debug log name
#       EXECUTE_DIR                       -execute-dir    executable directory


function print-options() {

        echo "Defined flags and variables"
        echo ""
        echo "Variable name                     Flag            Value"
        echo "-----------------------------------------------------------------"
        echo "COMPILE_CF                        -ccf            1 or 0"
        echo "PROVISION_KEYS                    -pk             1 or 0"
        echo "BUILD_SEV_SIMULATOR               -bss            1 or 0"
        echo "POLICY_KEY_FILE_NAME              -pkn            name"
        echo "POLICY_CERT_FILE_NAME             -cfn            name"
        echo "POLICY_STORE_NAME                 -psn            name"
        echo "CRYPTSTORE_NAME                   -csn            name"
        echo "DOMAIN_NAME                       -dn             name"
        echo "DATA_DIR                          -dd             directory"
        echo "SYMMETRIC_ENCRYPTION_ALGORITHM    -sea            alg name (see certifier)"
        echo "ASYMMETRIC_ENCRYPTION_ALGORITHM   -aen            alg name (see certifier)"
        echo "PROGRAM_NAME                      -pn             name"
        echo "VM_NAME                           -vmn            name"
        echo "TEST_TYPE                         -tt             simulated/real"
        echo "POLICY_FILE_NAME                  -pfn            name"
        echo "POLICY_SERVER_ADDRESS             -psa            ip address or localhost"
        echo "POLICY_SERVER_PORT                -psp            port number"
        echo "KEY_SERVER_ADDRESS                -ksa            ip address or localhost"
        echo "KEY_SERVER_PORT                   -ksp            port number"
        echo "OPERATION                         -op             operation"
        echo "CLEAN                             -clean          0/1"
        echo "DEPLOYMENT_ENCLAVE_TYPE           -et1            enclave types"
        echo "DEPLOYED_ENCLAVE_TYPE             -et2            enclave types"
        echo "DEPLOYMENT_POLICY_STORE_NAME      -psn1           deployment policy file name"
        echo "DEPLOYED_POLICY_STORE_NAME        -psn2           deployed policy store name"
        echo "DEPLOYMENT_CRYPTSTORE_NAME        -csn1           deployment cryptstore name"
        echo "DEPLOYED_CRYPTSTORE_NAME          -csn2           deployed cryptstore name"
        echo "NUM_PCR                           -npcr           number of pcrs"
        echo "PCRSTR                            -pcrs           pcr string"
        echo "TPM_DEVICE                        -tpm            tpm device name"
        echo "SEAL_STORE                        -seal           file name for seal hierarchy"
        echo "QUOTE_STORE                       -quote          file name of quote hierarchy"
        echo "QUOTE_CERT_FILE                   -quote_cert     file name for quote cert"
        echo "END_CERT_FILE                     -end_cert       file name of endorsement cert"
        echo "END_CERT_CHAIN_FILE               -end_chain      file name of endorsement cert"
        echo "ACTIVATE_HOST                     -act_host       IP for activation"
        echo "ACTIVATE_PORT                     -act_port       port number of activation"
        echo "COMPILE_ONLY                      -just-compile   don't do root required stuff"
        echo "TPM_MEASUREMENT_FILE_NAME         -tpm-mfn        tpm measurement file name"
        echo "SEV_DEVICE                        -sev-dev        sev device"
        echo "SEV_MEASUREMENT_FILE_NAME         -sev-mfn        sev measurement file name"
        echo "VM_KERNEL_FILE_NAME               -kernel-mfn     linux file name"
        echo "VM_INITRAM_FILE_NAME              -initram-mfn    initram file name"
        echo "VM_COMMAND_LINE                   -vm-cmd         vm command line"

        echo "CPU TYPE                          -cpu-type       cpu type"
        echo "NVCPUS                            -n-cpus         number of cpus"
        echo "CPU_MODEL                         -cpu-model      cpu model"
        echo "CPU_STEPPING                      -cpu-stepping   cpu stepping"
        echo "CPU_FAMILY                        -cpu-family     cpu family"
        echo "CPU_FEATURES                      -cpu-feat       cpu features"
        echo "VMM_TYPE                          -vmm-type       VMM type"
        echo "OVMF_LOCATION                     -ovmf-loc       ovmf file"
        echo "BUILD_VM                          -build-vm       Build VM"
        echo "TCB_VER                           -tcb            TCB version"
        echo "MIGRATE_VAL                       -migrate        migrate sev property"
        echo "SMT_VAL                           -smt            smt sev property"
        echo "REMOTE_VM                         -remote-vm      run remote VM test"
        echo "ENABLE_DEBUG_LOG                  -enable-log     Enable debug log"
        echo "DEBUG_LOG_NAME                    -log-name       Debug log name"
        echo ""
        echo "EXECUTE_DIR                       -execute-dir    executable directory"
        echo "-----------------------------------------------------------------"
        echo ""
}

# Defaults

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

EXECUTE_DIR="$CERTIFIER_ROOT/vm_model_tools/src"


function print-variables() {
        echo ""
        echo "Shell arguments"
        echo ""
        echo "Certifier root:                        $CERTIFIER_ROOT"
        echo "Example directory:                     $EXAMPLE_DIR"
        echo ""
        echo "Clean:                                 $CLEAN"
        echo "Verbose:                               $VERBOSE"
        echo "Compile Certifier flag:                $COMPILE_CF"
        echo "Build SEV simulator:                   $BUILD_SEV_SIMULATOR"
        echo "Provision keys:                        $PROVISION_KEYS"
        echo "Test type:                             $TEST_TYPE"
        echo "Program name:                          $PROGRAM_NAME"
        echo "VM name:                               $VM_NAME"
        echo "Operation:                             $OPERATION"
        echo "Compile only                           $COMPILE_ONLY"
        echo ""
        echo "Domain name:                           $DOMAIN_NAME"
        echo "Policy Key file name:                  $POLICY_KEY_FILE_NAME"
        echo "Policy cert file name:                 $POLICY_CERT_FILE_NAME"
        echo "Policy store file name:                $POLICY_STORE_NAME"
        echo "Cryptstore file name:                  $CRYPTSTORE_NAME"
        echo "Data directory name:                   $DATA_DIR"
        echo "Deployment enclave type                $DEPLOYMENT_ENCLAVE_TYPE"
        echo "Deployed enclave type                  $DEPLOYED_ENCLAVE_TYPE"
        echo "Deployment policy store name           $DEPLOYMENT_POLICY_STORE_NAME"
        echo "Deployed policy store directory        $DEPLOYED_POLICY_STORE_NAME"
        echo "Deployment cryptstore name             $DEPLOYMENT_CRYPTSTORE_NAME"
        echo "Deployed cryptstore name               $DEPLOYED_CRYPTSTORE_NAME"
        echo ""
        echo "Policy file name:                      $POLICY_FILE_NAME"
        echo "Policy Server address:                 $POLICY_SERVER_ADDRESS"
        echo "Policy server port:                    $POLICY_SERVER_PORT"
        echo "Key server address:                    $KEY_SERVER_ADDRESS"
        echo "Key server port:                       $KEY_SERVER_PORT"
        echo "Encryption Algorithm:                  $SYMMETRIC_ENCRYPTION_ALGORITHM"
        echo "Public key algorithm:                  $ASYMMETRIC_ENCRYPTION_ALGORITHM"
        echo ""
        echo "Build Sev simulator:                   $BUILD_SEV_SIMULATOR"
        echo ""
        echo "Number of pcrs measured                $NUM_PCR"
        echo "Pcr string                             $PCRSTR"
        echo "Name of TPM device                     $TPM_DEVICE"
        echo "TPM measurement file name              $TPM_MEASUREMENT_FILE_NAME"
        echo "SEV device                             $SEV_DEVICE"
        echo "SEV measurement file name              $SEV_MEASUREMENT_FILE_NAME"
        echo ""
        echo "Seal hierarchy file name               $SEAL_STORE"
        echo "Quote hierarchy file name              $QUOTE_STORE"
        echo ""
        echo "Quote Cert file                        $QUOTE_CERT_FILE"
        echo "Endorsement cert file                  $END_CERT_FILE"
        echo "Endorsement cert chain                 $END_CERT_CHAIN_FILE"
        echo "Activation service IP host             $ACTIVATE_HOST"
        echo "Activation service port                $ACTIVATE_PORT"
        echo ""
        echo "VM kernel file                         $VM_KERNEL_FILE_NAME"
        echo "VM initram file                        $VM_INITRAM_FILE_NAME"
        echo "VM command line                        $VM_COMMAND_LINE"
        echo "CPU type                               $CPU_TYPE"
        echo "Number of cpus                         $NVCPUS"
        echo "CPU model                              $CPU_MODEL"
        echo "CPU family                             $CPU_FAMILY"
        echo "CPU stepping                           $CPU_STEPPING"
        echo "CPU features                           $CPU_FEATURES"
        echo "VMM type                               $VMM_TYPE"
        echo "Build VM                               $BUILD_VM"
        echo ""
        echo "OVMF file location                     $OVMF_LOCATION"
        echo "TCB_VER                                $TCB_VER"
        echo "MIGRATE_VAL                            $MIGRATE_VAL"
        echo "SMT_VAL                                $SMT_VAL"
        echo ""
        echo "REMOTE_VM                              $REMOTE_VM"
        echo ""
        echo "ENABLE_DEBUG_LOG                       $ENABLE_DEBUG_LOG"
        echo "DEBUG_LOG_NAME                         $DEBUG_LOG_NAME"
        echo "EXECUTE_DIR                            $EXECUTE_DIR"
}


arg_string=$*
function process-args() {

        IFS=' ' read -ra array <<< "$arg_string"
        for (( i=0; i < $ARG_SIZE; i++ )); do
            #echo "Processing arg $i: ${array[i]}"

            if [[ ${array[i]} = "-dn" ]]; then
                    DOMAIN_NAME="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-pkn" ]]; then
                    POLICY_KEY_FILE_NAME="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-cfn" ]]; then
                    POLICY_CERT_FILE_NAME="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-psn" ]]; then
                    POLICY_STORE_NAME="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-csn" ]]; then
                    CRYPTSTORE_NAME="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-dd" ]]; then
                    DATA_DIR="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-sea" ]]; then
                    SYMMETRIC_ENCRYPTION_ALGORITHM="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-aen" ]]; then
                    ASYMMETRIC_ENCRYPTION_ALGORITHM="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-pn" ]]; then
                    PROGRAM_NAME="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-vmn" ]]; then
                    VM_NAME="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-tt" ]]; then
                    TEST_TYPE="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-pk" ]]; then
                    PROVISION_KEYS="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-bss" ]]; then
                    BUILD_SEV_SIMULATOR="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-ccf" ]]; then
                    COMPILE_CF="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-pfn" ]]; then
                    POLICY_FILE_NAME="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-psa" ]]; then
                    POLICY_SERVER_ADDRESS="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-psp" ]]; then
                    POLICY_SERVER_PORT="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-ksa" ]]; then
                    KEY_SERVER_ADDRESS="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-ksp" ]]; then
                    KEY_SERVER_PORT="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-op" ]]; then
                    OPERATION="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-clean" ]]; then
                    CLEAN="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-loud" ]]; then
                    VERBOSE="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-et1 " ]]; then
                    DEPLOYMENT_ENCLAVE_TYPE="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-et2" ]]; then
                    DEPLOYED_ENCLAVE_TYPE="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-psn1" ]]; then
                    DEPLOYMENT_POLICY_STORE_NAME="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-psn2" ]]; then
                    DEPLOYED_POLICY_STORE_NAME="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-csn1" ]]; then
                    DEPLOYMENT_CRYPTSTORE_NAME="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-csn2" ]]; then
                    DEPLOYED_CRYPTSTORE_NAME="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-npcr" ]]; then
                    NUM_PCR="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-pcrs" ]]; then
                    PCRSTR="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-tpm" ]]; then
                    TPM_DEVICE="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-seal" ]]; then
                    SEAL_STORE="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-quote" ]]; then
                    QUOTE_STORE="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-quote_cert" ]]; then
                    QUOTE_CERT_FILE="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-end_cert" ]]; then
                    END_CERT_FILE="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-end_chain" ]]; then
                    END_CERT_CHAIN_FILE="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-act_host" ]]; then
                    ACTIVATE_HOST="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-act_port" ]]; then
                    ACTIVATE_PORT="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-just-compile" ]]; then
                    COMPILE_ONLY="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-tpm-mfn" ]]; then
                    TPM_MEASUREMENT_FILE_NAME="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-sev-dev" ]]; then
                    SEV_DEVICE="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-sev-mfn" ]]; then
                    SEV_MEASUREMENT_FILE_NAME="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-kernel-mfn" ]]; then
              VM_KERNEL_FILE_NAME="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-vm-cmd" ]]; then
              VM_COMMAND_LINE="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-initram-mfn" ]]; then
              VM_INITRAM_FILE_NAME="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-cpu-type" ]]; then
              CPU_TYPE="${array[i+1]}"
            fi

            if [[ ${array[i]} = "-n-cpu" ]]; then
              NVCPUS="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-cpu-model" ]]; then
              CPU_MODEL="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-cpu-stepping" ]]; then
              CPU_STEPPING="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-cpu-family" ]]; then
              CPU_FAMILY="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-cpu-feat" ]]; then
              CPU_FEATURES="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-vmm-type" ]]; then
                    VMM_TYPE="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-ovmf-loc" ]]; then
                    OVMF_LOCATION="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-build-vm" ]]; then
                    BUILD_VM="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-tcb" ]]; then
                    TCB_VER="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-smt" ]]; then
                    SMT_VAL="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-migrate" ]]; then
                    MIGRATE_VAL="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-remote-vm" ]]; then
                    REMOTE_VM="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-enable-log" ]]; then
                    ENABLE_DEBUG_LOG="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-log-name" ]]; then
                    DEBUG_LOG_NAME="${array[i+1]}"
            fi
            if [[ ${array[i]} = "-execute-dir" ]]; then
                    EXECUTE_DIR="${array[i+1]}"
            fi
        done

        POLICY_CERT_FILE_NAME=$POLICY_CERT_FILE_NAME.$DOMAIN_NAME
        POLICY_STORE_NAME=$POLICY_STORE_NAME.$DOMAIN_NAME
        CRYPTSTORE_NAME=$CRYPTSTORE_NAME.$DOMAIN_NAME
        if [[ REMOTE_VM -eq 1 || $DEPLOYMENT_ENCLAVE_TYPE != $DEPLOYED_ENCLAVE_TYPE ]]; then
            DEPLOYMENT_POLICY_STORE_NAME="$POLICY_STORE_NAME.deployment"
            DEPLOYED_POLICY_STORE_NAME="$POLICY_STORE_NAME.deployed"
            DEPLOYMENT_CRYPTSTORE_NAME="$CRYPTSTORE_NAME.deployment"
            DEPLOYED_CRYPTSTORE_NAME="$CRYPTSTORE_NAME.deployed"
        else
            DEPLOYMENT_POLICY_STORE_NAME="$POLICY_STORE_NAME"
            DEPLOYED_POLICY_STORE_NAME="$POLICY_STORE_NAME"
            DEPLOYMENT_CRYPTSTORE_NAME="$CRYPTSTORE_NAME"
            DEPLOYED_CRYPTSTORE_NAME="$CRYPTSTORE_NAME"
        fi
}

# ----------------------------------------------------------------------------------


