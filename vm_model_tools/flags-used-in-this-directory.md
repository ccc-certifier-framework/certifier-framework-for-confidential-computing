# Flags used by VM model tool programs in this directory


This is a description of the parameters employed by the programs in this
directory.  Most of these programs have a function, "print-os-parameters",
which prints the parameters used by the programs.  The main programs are
cf_utility.exe, cf_key-client.exe, and cf-key-server.exe.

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
cf_utility_help           bool    false                 Help with params
certifier_service_URL     string  localhost/S           IP address for Certifier Service
service_port              int32   8124/S                Port on Certifier Service for certification service
enclave_type              string  simulated-enclave/S   Enclave type to use

data_dir                  string "./"                   Directory containing application specific directories
              Comment: Typically, the subdirectories of this are cf_data for the clients, service for
              the policy server and provisioning for provisioning machine.  This can be path
              relative or a full path name.
public_key_algorithm      string Enc_method_rsa_2048/*  Public key algorithm useed for certifier private keys
symmetric_key_algorithm   string Enc_method_aes_256_cbc_hmac_sha256/* Symmetric algorithm used certifier


Name                      Type    Default               Description
-----------
policy_domain_name        string  datica/S              Security policy domain name
policy_key_cert_file      string  policy_cert_file      File containing the policy cert
              Comment: The programs append the domain name to the actual file name used.  This file will have the
              same name in the cf_data, service and provisioning directories.
policy_store_filename     string  policy_store          Policy store file name
              Comment: The programs append the domain name to the actual file name used.  This file will have the
              same name in the cf_data, service and provisioning directories.
print_level               int32                         Print level for Certifier developer debugging (Dont use)
init_trust                bool    false/S               Tells the program to perform certification if no valid certification has been performed.
reinit_trust              bool    false                 Tells the program to perform certification even if a valid reinitialize certification exists.


## SEV specific flags

Name              Type    Default             Description
-----------
ark_cert_file     string  ark_cert.der*       Machine ark certificate file name
ask_cert_file     string  ask_cert.der*       Machine ask certificate file name
vcek_cert_file    string  vcek_cert.der*      Machine vcek certificate file name"
              Comment: As with the policy store name, this is NOT a path name but the file name as it appears
              in the final target directories.  You should probably never change these.

## Simulated enclave specific flags

Name                              Type    Default                           Description
-----------
attest_key_file                   string  attest_key_file.bin*              File containing simulated attestation key
measurement_file                  string  cf_utility.measurement            File containing simulated enclave measurement
platform_attest_endorsement_file  string  platform_attest_endorsement.bin   File containing the platform endorsement
              Comment: As with the policy store name, these are not path name but the file name as it appears
              in the final target directories.  You should probably never change these.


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
        Comment: Inconsistantly, this is a string.
tpm_measurement_file_name         string  tpm_cf_utility.measurement  Tpm enclave measurement
        Comment: Most programs don't use this.
trust_anchors string              ""                          Name of trust anchors fil"
        Comment: I should explain what these are.



## Cryptstore related flags

The cryptstore is a table of entries.  Each entry consists of a tag (The primary key or entry item name),
the "version" of the key (assumed monoatomic), and the type of value serialization which can either be "raw"
or a "key-message-serialized-protobuf" serialized protobuf.  There is also an exportable field which says
whether the key can be sent over the keyserver protocol (some private keys shouldn't be).

Name                Type    Default                           Description
-----------
entry_tag           string  "policy-key"                      Cryptstore entry name
entry_version       int32   0                                 Cryptstore entry version
entry_type          string "key-message-serialized-protobuf"  Cryptstore entry data type
exportable          bool    false/S                           Indicates whether entry value is exportable


The cryptstore supports a number of general operations.

Name                Type    Default   Description
-----------
print_cryptstore    bool    false     Print cryptstore
import_cryptstore   bool    false     Import unencrypted cryptstore
export_cryptstore   bool    false     Export cryptstore unencrypted
        Comment: Be careful using these, they disclose key values.


There are a number of parameters that govern key generation, storage and retrieval. Although the
API's employed by key-client and key-server do not require file input or output (so the keys
neen no special protection), users of the key-client application provide or receive values in files
with the named formats.  Obviously, these files should never be in a filesystem accessable by an
untrusted user.

Name                    Type    Default                           Description
-----------
keyname                 string  "primary-store-encryption-key"    Key name in key protobuf
duration                double  24.0 * 365.0                      Duration of key in key protobuf (in hours)
generate_symmetric_key  bool    false                             Generate symmetric key?
generate_public_key     bool    false,                            Generate public key?
get_item                bool    false                             Get item from cryptstore
put_item                bool    false                             Put item into cryptstor"
input_format            string  serialized-protobuf               Input file format of key data (alternative: raw)
input_file              string  in_1/S                            Input file name
output_format           string  serialized-protobuf               Output file format of key data (alternative: raw)
output_file             string  out_1/S                           Output file name


Finally, there are some familiar standard parameters.

Name                            Type    Default                  Description
-----------
encrypted_cryptstore_filename   string  encrypted_cryptstore     Encrypted cryptstore file name
key_server_url                  string  "localhost",             IP address of the keyserver service
key_server_port                 int32   8120                     Port for key-server service


