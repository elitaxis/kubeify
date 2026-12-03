# Test data

`app-key-pkcs1.txt` is a throwaway 2048-bit RSA key (PKCS#1 PEM) generated for
the tests: the in-process GitHub mock verifies app JWTs signed with it. It
never belonged to a real GitHub App. It is stored as `.txt` because `*.pem`
is ignored repository-wide.
