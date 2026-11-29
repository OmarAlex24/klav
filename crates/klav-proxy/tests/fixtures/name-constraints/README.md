# Name-constraint fixtures (ADR 0052 §15, layer 6)

Test data only: an Ed25519 CA whose critical NameConstraints extension permits
only `metadata.test`, a leaf inside it (`in.pem`, SAN `metadata.test`) and a
leaf outside it (`out.pem`, SAN `evil.test`), with their PKCS#8 keys in DER.
`klav-core` never signs a certificate outside its constraints (its CA key
signs once and is wiped), so the out-of-constraint leaf comes from the
`openssl` CLI. The client matrix in `klav-proxy` (`mode_b_e2e_tests`) checks
that each client accepts `in` and refuses `out`.

Made with OpenSSL 4.1.0:

```sh
openssl genpkey -algorithm ed25519 -out ca.key
openssl req -x509 -new -key ca.key -config ca.cnf -days 36500 -out ca.pem
# ca.cnf: basicConstraints=critical,CA:true,pathlen:0; keyUsage=critical,keyCertSign;
#         nameConstraints=critical,permitted;DNS:metadata.test; subjectKeyIdentifier=hash
openssl genpkey -algorithm ed25519 -out in.key
openssl req -new -key in.key -subj /CN=metadata.test -out in.csr
openssl x509 -req -in in.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 36500 -extfile in.cnf -out in.pem
# in.cnf: basicConstraints=critical,CA:false; keyUsage=critical,digitalSignature;
#         extendedKeyUsage=serverAuth; subjectAltName=DNS:metadata.test;
#         authorityKeyIdentifier=keyid; subjectKeyIdentifier=hash
# out: the same with evil.test
openssl pkey -in in.key -outform DER -out in.key.der
```

The CA's key is not kept.
