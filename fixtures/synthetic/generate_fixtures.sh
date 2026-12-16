#!/bin/sh
# Synthetic test-only key and certificate generation. Never production credentials.
set -eu
D="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
cd "$D"
printf 'Synthetic Repo32 test message\n' > message.bin
openssl genpkey -algorithm ED25519 -out ed25519-test-private.pem
openssl pkey -in ed25519-test-private.pem -pubout -out ed25519-test-public.pem
openssl pkeyutl -sign -inkey ed25519-test-private.pem -rawin -in message.bin -out ed25519-test.sig
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ecdsa-test-private.pem
openssl pkey -in ecdsa-test-private.pem -pubout -out ecdsa-test-public.pem
openssl dgst -sha256 -sign ecdsa-test-private.pem -out ecdsa-test.sig message.bin
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa-test-private.pem
openssl pkey -in rsa-test-private.pem -pubout -out rsa-test-public.pem
openssl dgst -sha256 -sign rsa-test-private.pem -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest -out rsa-test.sig message.bin
cat > root.cnf <<'EOF'
[req]
distinguished_name=dn
x509_extensions=v3_ca
prompt=no
[dn]
CN=Repo32 Synthetic Test Root
O=NONPRODUCTION TEST FIXTURE
[v3_ca]
basicConstraints=critical,CA:TRUE,pathlen:1
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always
EOF
cat > intermediate.cnf <<'EOF'
[req]
distinguished_name=dn
prompt=no
[dn]
CN=Repo32 Synthetic Test Intermediate
O=NONPRODUCTION TEST FIXTURE
[v3_ca]
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EOF
cat > leaf.cnf <<'EOF'
[req]
distinguished_name=dn
prompt=no
[dn]
CN=Repo32 Synthetic Code Signing Leaf
O=NONPRODUCTION TEST FIXTURE
[leaf]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=codeSigning
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EOF
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out root-test-private.pem
openssl req -new -x509 -key root-test-private.pem -sha256 -days 3650 -config root.cnf -out root-test.pem
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out intermediate-test-private.pem
openssl req -new -key intermediate-test-private.pem -config intermediate.cnf -out intermediate.csr
openssl x509 -req -in intermediate.csr -CA root-test.pem -CAkey root-test-private.pem -CAcreateserial -days 1825 -sha256 -extfile intermediate.cnf -extensions v3_ca -out intermediate-test.pem
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out leaf-test-private.pem
openssl req -new -key leaf-test-private.pem -config leaf.cnf -out leaf.csr
openssl x509 -req -in leaf.csr -CA intermediate-test.pem -CAkey intermediate-test-private.pem -CAcreateserial -days 365 -sha256 -extfile leaf.cnf -extensions leaf -out leaf-test.pem
openssl verify -CAfile root-test.pem -untrusted intermediate-test.pem -purpose codesign leaf-test.pem
printf 'Fixtures are synthetic test-only. Never use these keys/certificates for production.\n' > FIXTURES_NOTICE.txt
for role in owner custodian independent_witness security_reviewer; do
 openssl genpkey -algorithm ED25519 -out "ceremony-$role-private.pem"
 openssl pkey -in "ceremony-$role-private.pem" -pubout -out "ceremony-$role-public.pem"
done
