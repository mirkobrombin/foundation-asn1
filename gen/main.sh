#!/bin/sh
# Makes certificates, keys and signatures with OpenSSL and lists the values that
# it finds in them. Run it in an empty directory, with the output file as the
# argument. Each case is a line with its name, whether it is DER, and two sizes,
# then the bytes, then a line for each value with its position, its depth, the
# size of its head and content and whether it holds others.
set -e
out=$1
: > "$out"
add() {
    openssl asn1parse -inform DER -in "$2" |
        sed -nE 's/^ *([0-9]+):d=([0-9]+) +hl=([0-9]+) l= *([0-9]+|inf) +(cons|prim):.*/\1 \2 \3 \4 \5/p' > list
    printf '%s %s %s %s\n' "$1" "$3" "$(wc -c < "$2")" "$(wc -c < list)" >> "$out"
    cat "$2" list >> "$out"
}
export OPENSSL_CONF=/dev/null
for kind in rsa:2048 ed25519 ec:prime256v1 ec:secp384r1; do
    name=$(echo "$kind" | tr ':' '-')
    case $kind in
        rsa:*) set -- -algorithm RSA -pkeyopt rsa_keygen_bits:2048 ;;
        ec:*) set -- -algorithm EC -pkeyopt "ec_paramgen_curve:${kind#ec:}" ;;
        *) set -- -algorithm "$kind" ;;
    esac
    openssl genpkey "$@" -outform DER -out key.der 2> /dev/null
    openssl pkey -inform DER -in key.der -out key.pem
    openssl pkey -in key.pem -pubout -outform DER -out public.der
    openssl req -x509 -new -key key.pem -days 36500 -subj "/C=IT/O=Esempio è/CN=$name.example" -utf8 \
        -addext "subjectAltName=DNS:$name.example,IP:192.0.2.1,email:a@example.com" \
        -addext "keyUsage=critical,digitalSignature,keyCertSign" -outform DER -out cert.der -config /etc/ssl/openssl.cnf
    openssl req -new -key key.pem -subj "/CN=$name" -outform DER -out request.der -config /etc/ssl/openssl.cnf
    add "$name-key" key.der 1
    add "$name-public" public.der 1
    add "$name-certificate" cert.der 1
    add "$name-request" request.der 1
done
openssl x509 -inform DER -in cert.der -out cert.pem
echo "some text" > text
openssl cms -sign -in text -signer cert.pem -inkey key.pem -outform DER -nodetach -out signed.der
add signed signed.der 1
# A stream has lengths that are not known before.
openssl cms -sign -in text -signer cert.pem -inkey key.pem -outform DER -nodetach -stream -out stream.der
add stream stream.der 0
openssl ocsp -issuer cert.pem -cert cert.pem -reqout request.der > /dev/null 2>&1
add ocsp request.der 1
