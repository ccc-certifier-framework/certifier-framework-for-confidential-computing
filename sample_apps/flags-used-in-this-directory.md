# Flags used by sample app programs in this directory


This is a description of the parameters employed by the programs in this
directory.  Most of these programs have a function, "print-os-parameters",
which prints the parameters used by the programs.

This description is divided into parameters used by all the programs, the
cryptstore relevant parameters, platform specific parameters, and the
key-client/key-server parameters.

You need only specify platform specific flags if that platform is the enclave
type used.


## Commonly used flags


"*" in Default column indicates that the default is almost always right.
"?" in Default column indicates that the default is seldom right except
for testing.
"S" in column indicates that the default columns means it good prectice to
specify the parameter explicitly in invocations.


Name                      Type    Default               Description
-----------
print_all                 bool    false                 Verbose output
domain_name        string  datica/S              Security policy domain name
operation string  localhost/S           IP address for Certifier Service
policy_host string  localhost/S           IP address for Certifier Service
policy_port              int32   8124/S                Port on Certifier Service for certification service
enclave_type              string  simulated-enclave/S   Enclave type to use
data_dir                  string "./"                   Directory containing application specific directories
public_key_algorithm      string Enc_method_rsa_2048/*  Public key algorithm useed for certifier private keys
symmetric_key_algorithm   string Enc_method_aes_256_cbc_hmac_sha256/* Symmetric algorithm used certifier
server_app_host           string "localhost"            IP address for application server
server_app_port           int32   8124                  Port for server app server
policy_key_cert_file      string  policy_cert_file      File containing the policy cert
policy_store_filename     string  policy_store          Policy store file name


## SEV specific flags

Name              Type    Default             Description
-----------
ark_cert_file     string  ark_cert.der*       Machine ark certificate file name
ask_cert_file     string  ask_cert.der*       Machine ask certificate file name
vcek_cert_file    string  vcek_cert.der*      Machine vcek certificate file name"

## Simulated enclave specific flags

Name                              Type    Default                           Description
-----------
attest_key_file                   string  attest_key_file.bin*              File containing simulated attestation key
measurement_file                  string  cf_utility.measurement            File containing simulated enclave measurement
platform_attest_endorsement_file  string  platform_attest_endorsement.bin   File containing the platform endorsement

## Gramine specific flags

Name              Type    Default             Description
-----------
gramine_cert_file string "sgx.cert.der"       SGX certificate file name


## TPM enclave specific flags

The TPM enclaves take some additional arguments not present in other enclaves.  This is due first to
the "activate credential" procedure to sign quoting keys.  Support is implemented in the applications
and the policy server which anticipate an additional service for this activation.  In addition,
the TPM measurements consist of a list of PCRs and a hash constructed from them.  The activation
procedure also relies on a list of trusted manufacturer certificates.

Name                              Type    Default             Description
-----------
tpm_device                        string  /dev/tpm0           tpm device
run_first_pass                    bool    false/S             Run first pass in this invocation
pcr_num                           int32   -1                  Integer parameter
num_pcrs                          int32   1/S                 Number of pcrs used for attestation
pcrs_str                          string  "7"                 Comma seperated list of pcr resgiters
seal_hierarchy_file_name          string  seal_hierarchy.bin  Seal hierarchy save file name
quote_hierarchy_file_name         string  quote_hierarchy.bin Quote hierarchy save file name
quote_cert_file                   string  ./cf_data/quote_cert.crt Quote cert filename
endorsement_cert_file_name        string  ""                  Tpm cert file name"
endorsement_cert_chain_file       string  ""                  Endorsement cert chain file name
activate_service_host string      localhost                   IP address of activate service host
activate_service_port             "8130"                      IP address for activate service port
tpm_measurement_file_name         string  tpm_cf_utility.measurement  Tpm enclave measurement
trust_anchors string              ""                          Name of trust anchors fil"

