# Object Content-Encoding

Content codings are opaque object metadata. PUT and multipart creation preserve
an ordered list of at most 16 HTTP tokens, 64 bytes each and 512 bytes total.
Whitespace around commas is normalized. Valid custom coding names remain intact;
malformed, repeated-field or oversized input is rejected. Stored object bytes,
ETags and checksums always describe the supplied encoded bytes. This layer never
compresses or decompresses them.

The optional serde-default `content_encoding` field uses the existing V2 metadata
format. A missing field remains absent when serialized, preserving prior canonical
metadata/receiver fingerprints. Reference and native multipart session metadata
carry the same field through durable create, reopen and completion.

Copy's default COPY directive preserves the source value. REPLACE takes the new
value, or removes it when omitted. GET/HEAD return it alongside the stored byte
length; byte ranges address the encoded representation. Their explicit response
Content-Encoding override uses the same bounded token grammar.

Only PUT/UploadPart bodies which s3s has actually transformed into an AWS decoded
stream may remove a final `aws-chunked` transport token. `gzip, aws-chunked` becomes
`gzip`; `aws-chunked` alone leaves no object content coding. An undecoded marker,
duplicate marker or wrong coding order is rejected. UploadPart cannot replace
object metadata: set ordinary codings on CreateMultipartUpload instead.
