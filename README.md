
# Generating ProtoBuf

## Prerequisites

Go must be installed.

## Steps
Simply run:

    make generate
    make all

This will automatically handle pulling down the remaining dependencies (e.g. `protoc`), generating the `*.pb.go`
files and placing those files in the repository. After that, you can use git (e.g. `git status`) to review the
changes.

# MOC certificates and gRPC TLS

The certificate helpers generate RSA-3072 keys. Renewal that generates a new key
upgrades smaller RSA keys to 3072 bits and preserves larger key sizes.
Existing certificates and explicit key-reuse paths keep their keys until rotated.

The shared MOC gRPC client requires TLS 1.3. Servers must already support it.
Key exchange and TLS 1.3 cipher suite preference remain controlled by Go's TLS
implementation, not by Windows Schannel policy.

# Contributing

This project welcomes contributions and suggestions.  Most contributions require you to agree to a
Contributor License Agreement (CLA) declaring that you have the right to, and actually do, grant us
the rights to use your contribution. For details, visit https://cla.opensource.microsoft.com.

When you submit a pull request, a CLA bot will automatically determine whether you need to provide
a CLA and decorate the PR appropriately (e.g., status check, comment). Simply follow the instructions
provided by the bot. You will only need to do this once across all repos using our CLA.

This project has adopted the [Microsoft Open Source Code of Conduct](https://opensource.microsoft.com/codeofconduct/).
For more information see the [Code of Conduct FAQ](https://opensource.microsoft.com/codeofconduct/faq/) or
contact [opencode@microsoft.com](mailto:opencode@microsoft.com) with any additional questions or comments.
