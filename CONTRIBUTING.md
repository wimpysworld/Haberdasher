# Contributing

I built Haberdasher as a personal tool to publish my own packages to `wimpys.world`. It is not a general-purpose project, and I do not plan to cut releases or support other setups.

Because of that:

- GitHub Issues and Discussions are disabled.
- I am not accepting feature requests, new configuration options, or unsolicited pull requests.
- If you want to adapt Haberdasher for your own repositories, please fork it. The source is public under the [Blue Oak Model License 1.0.0](LICENSE), and you are welcome to reuse or modify it for your own needs.

## Security reports

If you find a security issue affecting the published `wimpys.world` repositories or signing pipeline, please report it privately. See [SECURITY.md](SECURITY.md) for how to submit a private advisory.

## Repository conventions

For anyone working on a fork or an agreed bug fix:

- Follow the [Code of Conduct](CODE_OF_CONDUCT.md).
- Write commit messages in [Conventional Commits](https://www.conventionalcommits.org/) format.
- Run changes through the Nix shell and Just recipes (`just setup`, `just check-tools`, `just build`, `just test`, `just lint`, and `just proof` on `x86_64-linux`).
- Any contribution submitted to this repository is licensed under the [Blue Oak Model License 1.0.0](LICENSE).
