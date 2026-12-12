# Verify the scanent @VERSION@ launcher

The zip and the image it runs are both signed, keyless, by the release
workflow of github.com/RodnaPamet/scanent at the tag `v@VERSION@`.

    VERSION=@VERSION@
    IDENTITY="https://github.com/RodnaPamet/scanent/.github/workflows/release.yml@refs/tags/v$VERSION"
    ISSUER="https://token.actions.githubusercontent.com"

## The zip

    sha256sum -c "scanent-launcher-$VERSION.zip.sha256"
    cosign verify-blob "scanent-launcher-$VERSION.zip" \
      --bundle "scanent-launcher-$VERSION.zip.sigstore.json" \
      --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$ISSUER"
    gh attestation verify "scanent-launcher-$VERSION.zip" --repo RodnaPamet/scanent \
      --bundle "scanent-launcher-$VERSION.zip.provenance.jsonl"

## The image

The scripts run exactly this image, by digest:

    @IMAGE@

    cosign verify "@IMAGE@" \
      --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$ISSUER"

When `cosign` is installed, the scripts run that check themselves before the
first run of a digest, and remember that it passed (under
`~/.cache/scanent/verified/`, or `%LOCALAPPDATA%\scanent\verified\` on
Windows). Without `cosign` they say so on every run, and run the image
unchecked.

The full page is docs/verify-a-release.md in the repository.
