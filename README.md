<p align="center">
  <img src="dotdot_grafana.jpeg" alt="dotdot-grafana logo" width="320">
</p>

<h1 align="center">dotdot-grafana</h1>

<p align="center">
  Grafana CVE-2021-43798 directory traversal testing tool
</p>

### A directory traversal check for Grafana 8.x

> “Shall we play a game?”

`dotdot-grafana` is a Python security-testing tool for CVE-2021-43798. It probes Grafana plugin paths and can display returned file contents with `-v`. It also supports a custom plugin list and Windows-style paths.

## The vulnerability

Grafana versions **8.0.0-beta1 through 8.3.0** were vulnerable to path traversal in the public plugin-resource route. An unauthenticated remote user could potentially read files accessible to the Grafana process. Patched releases include **8.0.7, 8.1.8, 8.2.7, and 8.3.1**.

## Usage

```bash
python3 dotdot_grafana.py <target> <file-path> [options]
```

Examples:

```bash
python3 dotdot_grafana.py -p 3000 -v 192.0.2.10 /etc/passwd
```

```bash
python3 dotdot_grafana.py -p 8080 -W -v 192.0.2.11 "C:\Windows\win.ini"
```

### Arguments and options

- `<target>` — Target Grafana host or IP address.
- `<file-path>` — File path to check on the target.
- `-p`, `--port` — Target port; defaults to `80`.
- `-v`, `--verbose` — Print file contents when a non-empty response is returned.
- `-w`, `--wordlist` — Read plugin names to try from a custom text file, one per line.
- `-t`, `--timeout` — Set the request timeout in seconds; defaults to `10`.
- `-W`, `--windows` — Use Windows-style path traversal for a Windows target.

## Use responsibly

For authorized security testing and education only. Use only against systems you own or have explicit permission to assess. Upgrade affected Grafana installations to a fixed release.

## References

- [Grafana Security Advisory — GHSA-8pjx-jj86-j47p](https://github.com/grafana/grafana/security/advisories/GHSA-8pjx-jj86-j47p)
- [Grafana Labs: CVE-2021-43798 update](https://grafana.com/blog/an-update-on-0day-cve-2021-43798-grafana-directory-traversal/)
- [NVD: CVE-2021-43798](https://nvd.nist.gov/vuln/detail/CVE-2021-43798)

**Author:** [sideswipe](https://github.com/sideswipeishacking)
