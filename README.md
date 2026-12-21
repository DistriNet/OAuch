# README #

OAuch is an open-source security best practices and threats analyzer for OAuth 2.0 authorization server
implementations. Its main goal is to encourage providers to secure their services by uncovering relevant
threats and pointing out security improvements that could be made in the implementation. OAuth 
implementations are tested using a large set of security-related test cases. The tests are based on the
requirements put forth by the original OAuth 2.0 specification, as well as other documents that refine 
the security assumptions and requirements. These documents include the OAuth threat model, the Security 
Best Current Practices, and others. In addition to OAuth, OAuch also supports OpenID Connect providers.

This repository contains a version of OAuch that runs in single-user mode.

## Build and Run

To build and run the source code in this repository, please follow the following steps:

(1) Clone or download the repository

(2) Open the project in Visual Studio. You can download [a free version of Visual Studio](https://visualstudio.microsoft.com/vs/community/).
  Building the project manually (using dotnet build/msbuild) or using VS Code will also work, but might
  require more effort.

(3) (optional) Modify the connection string for the database. By default, OAuch stores its data in
  a SQLite database file. The connection string can be modified in the `appsettings.json` file of
  the `OAuch` project.
  If you wish to store the data in LocalDB (a database based on MS SQL Server that is installed
  together with Visual Studio), you could use the following connection string:
  `Server=(localdb)\\mssqllocaldb;Database=OAuch;Trusted_Connection=True;MultipleActiveResultSets=true`

(4) (optional) Modify Windows' `hosts` file to override the DNS resolution of oauch.io. Go to the directory
  `C:\Windows\System32\drivers\etc` and open the `hosts` file in a text editor. Make sure the text editor
  has administrative privileges (i.e., it has been started via the 'Run as administrator' option). Add
  the following line to the file and save it:

    127.0.0.1   oauch.io

  Make sure you close all your browser windows after this change. Many browsers use an internal DNS cache
  that is only reset after you close the browser.

(5)  Run the project. A web browser window will open and will redirect to https://oauch.io/. If you have
  not made the changes from step (4), you will need to change this address to https://localhost/.
  You are now ready to use OAuch on your local computer!

## Docker

Pull the [published OAuch image](https://hub.docker.com/r/pieterphilippaerts/oauch-image) and create a volume for the SQLite database and generated certificate.

```sh
docker pull pieterphilippaerts/oauch-image:latest
docker volume create oauch-volume
```

Choose one of the following commands. Each example binds the published port to the host's loopback address and keeps your data in `oauch-volume` when you stop the container. If you already store data in a local directory, keep using your existing mount (for example, `-v ./db:/db`) in place of `-v oauch-volume:/db`.

### HTTPS with a self-signed certificate (default)

```sh
docker run --rm --name oauch -p 127.0.0.1:8443:443 -v oauch-volume:/db pieterphilippaerts/oauch-image:latest
```

Open <https://localhost:8443>. Your browser will warn you about the self-signed certificate. OAuch saves it in `/db/selfsigned-certificate.pfx` and checks at startup whether it needs renewal.

### HTTPS with your own certificate

Place the files in a local `certs` directory. The examples below mount it read-only and use the same HTTPS port as above. Open the site using a hostname covered by your certificate.

**PFX** — Use a file containing the certificate and private key. For a password-protected file, set `Kestrel__Certificates__Default__Password` in your shell environment before running the command. Docker passes its value through to the container.

```sh
docker run --rm --name oauch -p 127.0.0.1:8443:443 -v oauch-volume:/db \
  -v ./certs:/certs:ro \
  -e Kestrel__Certificates__Default__Path=/certs/cert.pfx \
  -e Kestrel__Certificates__Default__Password \
  pieterphilippaerts/oauch-image:latest
```

**PEM** — Use separate certificate and private key files.

```sh
docker run --rm --name oauch -p 127.0.0.1:8443:443 -v oauch-volume:/db \
  -v ./certs:/certs:ro \
  -e Kestrel__Certificates__Default__Path=/certs/cert.pem \
  -e Kestrel__Certificates__Default__KeyPath=/certs/key.pem \
  pieterphilippaerts/oauch-image:latest
```

### Plain HTTP (opt-in)

Set `OAUCH_HTTP_ONLY=true` to listen only on HTTP port 8080. OAuch skips certificate loading, certificate generation and HTTPS redirection. Omit the variable or set it to `false` to use HTTPS on port 443 again.

```sh
docker run --rm --name oauch -p 127.0.0.1:8080:8080 -v oauch-volume:/db -e OAUCH_HTTP_ONLY=true pieterphilippaerts/oauch-image:latest
```

Open <http://localhost:8080>. To use port 80 on the host, change the mapping to `-p 127.0.0.1:80:8080`.

**Keep HTTP private.** OAuch handles OAuth credentials and tokens. Use plain HTTP only on a trusted local machine or behind a reverse proxy that provides HTTPS. If the proxy runs in another container, connect both containers to a private Docker network, omit `-p` and forward requests to `http://oauch:8080`.

The default OAuth callback URI remains `https://oauch.io/Callback`. For a different deployment address, set the callback URI in the site's OAuch settings and register the same URI with the OAuth provider.

### Build locally or publish to Docker Hub

With Docker running, open PowerShell in the repository root and run

```powershell
./publish_docker.ps1
```

- **Build locally** by pressing Enter at each prompt. This builds `oauch:latest` for your local platform. You can choose a different image name and tag. Use the resulting image in place of `pieterphilippaerts/oauch-image:latest` in the run commands above.
- **Publish to Docker Hub** by typing `publish`. Enter your Docker Hub username, which is required and has no default. The image name defaults to `oauch-image` and the version tag defaults to today's date (`yyyy.MM.dd`). At the password prompt, **press Enter if you're already signed in** to skip `docker login`. Otherwise, enter your password or personal access token. The script creates or reuses the `oauch-builder` Buildx builder and pushes both the version tag and `latest` to `<username>/<image-name>` for `linux/amd64`, `linux/arm64` and `linux/arm/v7`.

You can supply any of `-Mode` (`build` or `publish`), `-ImageName`, `-Tag` and `-DockerHubUsername`. The script prompts for missing or blank values as needed.

To build locally without PowerShell, run these commands from the repository root.

```sh
cd src/OAuch
docker build -t oauch:latest .
```

## Online version

Alternatively, you can try OAuch on <https://oauch.io/>
