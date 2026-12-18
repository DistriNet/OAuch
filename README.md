# README #

OAuch is an open-source security best practices and threats analyzer for OAuth 2.0 authorization server
implementations. Its main goal is to encourage providers to secure their services by uncovering relevant
threats and pointing out security improvements that could be made in the implementation. OAuth 
implementations are tested using a large set of security-related test cases. The tests are based on the
requirements put forth by the original OAuth 2.0 specification, as well as other documents that refine 
the security assumptions and requirements. These documents include the OAuth threat model, the Security 
Best Current Practices, and others. In addition to OAuth, OAuch also supports OpenID Connect providers.

This repository contains a version of OAuch that runs in single-user mode.

**Build and Run**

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

**Docker**

The OAuch code can be built into a Docker container. This makes it possible to run OAuch in a reproducible environment without manually installing all dependencies on the host system. To build and run the container, execute these commands:

    cd src/OAuch
    docker build -t oauch .
    docker run --name oauch -p 8443:443 -v ./db:/db oauch:latest
    
This starts the OAuch container and makes it available at:

    https://localhost:8443

By default, the container generates a self-signed HTTPS certificate (stored in the `/db` volume, so it survives restarts and is renewed automatically before it expires). Your browser will show a certificate warning. To use your own certificate instead, mount it into the container and point to it with the standard Kestrel settings:

    # PFX file
    docker run --name oauch -p 8443:443 -v ./db:/db -v ./certs:/certs \
      -e Kestrel__Certificates__Default__Path=/certs/cert.pfx \
      -e Kestrel__Certificates__Default__Password=<password> oauch:latest

    # PEM files
    docker run --name oauch -p 8443:443 -v ./db:/db -v ./certs:/certs \
      -e Kestrel__Certificates__Default__Path=/certs/cert.pem \
      -e Kestrel__Certificates__Default__KeyPath=/certs/key.pem oauch:latest

**Online version**

Alternatively, you can try OAuch on <https://oauch.io/>
