# asn1

ASN.1 in its binary forms DER and BER, for Foundation programs that read and write certificates, keys
and the messages of protocols.

- `Parse` reads a value in DER and refuses every other form of it. `ParseBER` reads the looser BER, and
  `ParseFirst` the value that some bytes start with. An error tells at which byte it is.
- `Root`, `Item`, `Tagged` and `Each` walk the values, and `Type`, `Class`, `Number` and `Len` describe
  them. `Raw` returns the bytes of a value, as signatures cover them.
- `AsInteger`, `AsNumber`, `AsBool`, `AsBytes`, `AsBits`, `AsObject`, `AsText` and `AsTime` return what
  a value holds. `AsText` knows the old kinds of text too.
- `NewWriter` writes DER: `StartSequence`, `StartSet`, `StartTagged`, `StartBytes`, `StartBits` and
  `End` around `Integer`, `Unsigned`, `Object`, `UTF8`, `Time` and so on. `Implicit` gives the next
  value a tag of the structure. Sets are put in order.

Values nest 100 deep at most. What a value means is up to the program: this package knows no schema.

## Use

```
dependency asn1 ^0.1.0 registry foundation
```

```foundation
import asn1
import octets

fn signatureParts(data octets.Octets) Option<octets.Octets> {
    const document = asn1.Parse(data) else {
        return .None
    }
    const first = document.Item(document.Root(), 0) else {
        return .None
    }
    document.AsNumber(first)
}

fn algorithm(name String) Result<octets.Octets, String> {
    var out = asn1.NewWriter()
    out.StartSequence()
    out.Object(name)
    out.Null()
    out.End()
    out.Finish()
}
```

The tests read certificates, keys and signatures that OpenSSL made, compare every value with those
that OpenSSL lists, and write them again byte for byte. `gen/main.sh` makes them.

## License

MIT OR Apache-2.0.
