# Flags used by the utility programs in this directory


This is a description of the parameters employed by the programs in this
directory.  Most of these programs have a function, "print-os-parameters",
which prints the parameters used by the programs.  The main programs are
cf_utility.exe, cf_key-client.exe, and cf-key-server.exe.

This description is divided into parameters used by all the programs, the
cryptstore relevant parameters, platform specific parameters, and the
key-client/key-server parameters.

You need only specify platform specific flags if that platform is the enclave
type used.



"*" in Default column indicates that the default is almost always right.
"?" in Default column indicates that the default is seldom right except
for testing.
"S" in column indicates that the default columns means it good prectice to
specify the parameter explicitly in invocations.


## Flags for cert utility

The cert utility generates keys in a trusted environment, including the policy key
and the attestation and endorsement keys and certs.  It is used extensively in the
test scripts.

Policy certs bear a policy name and a policy authority.

-----------
| Name | Type | Default | Description |
| :--- | :--- | :--- | :--- |
|print_all bool  false Promiscuous printing for debug|
|operation | string  | "" | Generate policy key and self-signed cert|
|domain_name | string  | "datica" | domain name|
|policy_authority_name | string  | "policyAuthority" | policy authority name|
|policy_key_name | string  | "policyKey" | key name|
|policy_key_type | string  | Enc_method_rsa_2048_private | policy key type|
|policy_key_output_file  | string  | "policy_key_file.bin" | policy key file|
|policy_cert_output_file | string  | "policy_cert_file.bin" | policy cert file|
-----------


You should probably not change the platform or attestation parameters.

-----------
| Name | Type | Default | Description |
| :--- | :--- | :--- | :--- |
|platform_key_name | string | "platformKey" | Platform key name|
|platform_key_type | string | Enc_method_rsa_2048_private | Platform key type|
|platform_authority_name | string | "platformAuthority" | Platform authority name|
|platform_key_output_file | string | "platform_key_file.bin" | Platform key file|
|attest_key_name | string | "attestKey" | Attest key name|
|attest_key_type | string Enc_method_rsa_2048_private | Attest key type|
|attest_key_output_file | string | "attest_key_file.bin" | Attest key file|
|attest_authority_name | string | "attestAuthority" | Attest authority name|
|platform_attest_endorsement | string | "platform_attest_endorsement.bin" | Platform attest_endorsement platform key file|
-----------


For general key generation output, here are the arguments.

-----------
| Name | Type | Default | Description |
| :--- | :--- | :--- | :--- |
|key_output_file | string | "output.bin" | Key output file name|
|key_type | string | Enc_method_rsa_2048 | Key type|
|key_name | string | "anonymous" | Key name|
|cert_output_file | string | "cert_file.bin" | Cert file name|
-----------


## Flags for embedding policy key and measurements (measurement_init, measurement_utility, embed_policy_key)


## Flags for policy utilities

There are a lot of policy generation utilities.

These build simple clauses and sign them:
  make_simple_vse_clause constructs a simple predicate "subject verb object".
  make_unary_vse_clause  constructs a simple predicate "subject verb".
  make_indirect_vse_clause constructs complex clause "subject1 verb1 clause".
  make_signed_claim_from_vse_clause sign a clause.

  appoint_platform this appoints a root for a platfrom from a cert.

  make_environment constructs an environment noun for a complex platform.
  make_platform constructs an platform noun for a complex platform.
  make_property constructs a platform property (e.g.- migrate)
  combine_properties combines platform properties.

  combine_policy_certs combines policy certs.
  policy_generator jason based policy generator.

Here are some simple utilities that are common parameters.
  print_packaged_claims prints the policy package used by the POlicy server.
  print_vse_clause prints an unsigned policy statement of any type
  print_signed_claim prints a signed claim.  These all share common
  parameters.


-----------
| Name | Type | Default | Description |
| :--- | :--- | :--- | :--- |
Name                      Type    Default             Description
|print_level | int32 | 1 | Print level|
|input | string | "simple_clause.bin" | Input file name|
-----------

  package_claims packages signed statements into a single policy file.

For combine_certs:

-----------
| Name | Type | Default | Description |
| :--- | :--- | :--- | :--- |
|input | string | "input1,input2,...,inputk" | input file|
|output | string | "claims_sequence.bin" | output file|
|existing_certs | string | "my_certs" | Existing certs input file name|
|new_cert_file | string | "" | New cert input file name|
|output | string | "my_certs" | Output file name|
|init | bool | true | initialized | output file|
|add_cert | bool| false | Add cert to existing aggregate file|
-----------

For combine_properties, the string parameter in is a comma seperated list of
property files.   The same applies to make_cert_chain

The other programs have many commmon flags.  Different subjects have different
flags and files.  Example uses are in sample_apps.


-----------
| Name | Type | Default | Description |
| :--- | :--- | :--- | :--- |
|output  | string | "simple_clause.bin" | Output file name|
|print_all  | bool  | false | Verbose output|
|key_subject | string  | ""  | Key subject file|
|measurement_subject | string  | ""  | Measurement subject file|
|platform_subject | string  | "" | Platform subject file|
|environment_subject | string  | "" | Environment subject file|
|cert_subject | string  | "" | Cert file subject|
|verb | string  | "verb" | Verb to use|
|key_object | string  | "" | Key object file"|
|measurement_object | string  | "" | Measurement object file|
|platform_object | string  | ""  | Platform object file|
|environment_object | string  | "" | Environment object file|
|clause | string  | "" | Clause file to be used|
|config | string  | ""  | Registers (like PCRs)|
|properties_file | string  | ""  | Comma seperated properties files|
|property_name | string  | "" | Property name|
|property_type | string | ""  | Property type|
|comparator | string  | "=" | Comparator|
|int_value | uint64  | 0 | Integer value|
|string_value | string  | "" | String value|
-----------


For signing:

-----------
| Name | Type | Default | Description |
| :--- | :--- | :--- | :--- |
|private_key_file | string  | "" | Signing key file|
|duration  | double  | 24 | Validity in hours|
|descipt | string  | "" | Descriptor|
|signing_alg string | Enc_method_rsa_2048_sha256_pkcs_sign | Signing algorithm to use|
-----------

