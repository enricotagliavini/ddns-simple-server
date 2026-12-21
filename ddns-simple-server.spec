# GitHub release tag prefix: "b" = beta/pre-release, "v" = stable. Source0 points
# at the sdist of the GitHub Release tagged with this prefix plus the version.
# When bumping Version, keep the prefix in sync with the tag you actually push
# (see the "Releases" note in AGENTS.md).
%global gh_tag b%{version}
# Upstream artifact filenames use the normalized project name (underscores),
# even though the project name itself uses hyphens.
%global pypi_name ddns_simple_server

Name:           ddns-simple-server
Version:        0.2.0
Release:        %autorelease
Summary:        Simple Dynamic DNS daemon that updates BIND named records via nsupdate

License:        GPL-3.0-only
URL:            https://github.com/enricotagliavini/ddns-simple-server
# Build from the source distribution attached to the GitHub Release, not the
# pre-built wheel, as required by the Fedora packaging guidelines.
Source0:        %{url}/releases/download/%{gh_tag}/%{pypi_name}-%{version}.tar.gz

BuildArch:      noarch
# EL9's stock python3 is 3.9, below this package's requires-python (>=3.12),
# so build against the python3.14 stack there. EL10 and Fedora ship a new
# enough stock python3, so they need nothing. The EL9 python version is an
# overridable global: rpmbuild --define 'el9_python_version 3.12' ...
%if 0%{?rhel} == 9
%{!?el9_python_version: %global el9_python_version 3.14}
%global python3_pkgversion %{el9_python_version}
BuildRequires:  python%{el9_python_version}-devel
%else
BuildRequires:  python3-devel
%endif
BuildRequires:  systemd-rpm-macros
# The end-to-end client test drives scripts/update_dns_record.sh, which needs
# curl and openssl. The test skips when they are missing, but we want it to run.
BuildRequires:  curl
BuildRequires:  openssl
# The daemon updates the zone by running nsupdate, which bind-utils provides.
Requires:       bind-utils
# The shipped helper scripts use curl and openssl at runtime.
Recommends:     curl
Recommends:     openssl

%description
ddns-simple-server is a small Dynamic DNS (DDNS) daemon that updates BIND
named records on behalf of remote clients. A client reports its current public
IP; the server authenticates the request with an HMAC-SHA256 signature and, if
the IP changed, runs nsupdate (TSIG) to replace the zone's A, AAAA and TXT
records.

The service is systemd-first: it runs in the foreground and logs to the
journal. The package ships a systemd unit, an example configuration in
/etc/ddns-simple-server, a sysusers.d snippet that creates the ddns service
account, and helper scripts for generating API keys and sending signed
updates.

TLS is outsourced: run the daemon behind a front proxy (nginx, Caddy, httpd)
that terminates TLS; the daemon itself speaks cleartext HTTP only.

%prep
%autosetup -n %{pypi_name}-%{version}

%generate_buildrequires
%pyproject_buildrequires -x dev

%build
%pyproject_wheel

%install
%pyproject_install
%pyproject_save_files -l ddns_simple_server

# systemd unit
install -Dm 0644 -t %{buildroot}%{_unitdir} systemd/ddns-simple-server.service

# Service account. Shipped as a sysusers.d snippet: rpm (4.20 and newer) runs
# systemd-sysusers before unpacking the payload, so the ddns user and group
# already exist when the config files below are installed. No useradd
# scriptlets are needed. The 'g' line makes the group explicit (a 'u' line
# creates a same-named group implicitly and uses it as the primary group);
# the '!' suffix on 'u' fully locks the account (also for non-password auth
# like SSH) and requires systemd >= 257, which RHEL9 (252-255) lacks — so
# the suffix is omitted there only.
install -d -m 0755 %{buildroot}%{_sysusersdir}
%if 0%{?rhel} == 9
cat > %{buildroot}%{_sysusersdir}/ddns-simple-server.conf <<'EOF'
#Type Name ID  GECOS                       Home directory Shell
g    ddns -    -                           -               -
u    ddns -    "ddns-simple-server daemon" -               -
EOF
%else
cat > %{buildroot}%{_sysusersdir}/ddns-simple-server.conf <<'EOF'
#Type Name ID  GECOS                       Home directory Shell
g    ddns -    -                           -               -
u!   ddns -    "ddns-simple-server daemon" -               -
EOF
%endif

# Example configuration. It can hold inline API keys, so it is mode 0600 and
# owned by the service account; noreplace preserves local edits on upgrade.
install -Dm 0600 etc/ddns-simple-server/ddns-simple-server.ini \
    %{buildroot}%{_sysconfdir}/ddns-simple-server/ddns-simple-server.ini
# Directory for per-user TSIG keys and API key files (secrets).
install -d -m 0700 %{buildroot}%{_sysconfdir}/ddns-simple-server/keys

# Helper scripts: server-side API key generation and the signed client.
install -Dm 0755 -t %{buildroot}%{_libexecdir}/ddns-simple-server \
    scripts/generate_api_key.sh scripts/update_dns_record.sh

%check
%pytest

%post
%systemd_post ddns-simple-server.service

%preun
%systemd_preun ddns-simple-server.service

%postun
%systemd_postun_with_restart ddns-simple-server.service

%files -f %{pyproject_files}
%license LICENSE
%doc README.md
%{_bindir}/ddns-simple-server
%{_unitdir}/ddns-simple-server.service
%{_sysusersdir}/ddns-simple-server.conf
%dir %{_sysconfdir}/ddns-simple-server
%dir %attr(0700,ddns,ddns) %{_sysconfdir}/ddns-simple-server/keys
%config(noreplace) %attr(0600,ddns,ddns) %{_sysconfdir}/ddns-simple-server/ddns-simple-server.ini
%dir %{_libexecdir}/ddns-simple-server
%{_libexecdir}/ddns-simple-server/generate_api_key.sh
%{_libexecdir}/ddns-simple-server/update_dns_record.sh

%changelog
%autochangelog
