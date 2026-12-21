param(
    [string] $Mode,
    [string] $ImageName,
    [string] $Tag,
    [string] $DockerHubUsername
)

$ErrorActionPreference = 'Stop'
# Check Docker's exit codes explicitly, including the expected missing-builder case.
$PSNativeCommandUseErrorActionPreference = $false

function Read-Setting([string] $Value, [string] $Prompt, [string] $Default) {
    if ([string]::IsNullOrWhiteSpace($Value)) {
        $Value = Read-Host "$Prompt [$Default]"
    }
    if ([string]::IsNullOrWhiteSpace($Value)) {
        return $Default
    }
    return $Value.Trim()
}

function Invoke-Docker {
    docker @args
    if ($LASTEXITCODE -ne 0) {
        throw "Docker $($args[0]) failed with exit code $LASTEXITCODE."
    }
}

function Connect-DockerHub([string] $Username) {
    $password = Read-Host 'Docker Hub password or access token (press Enter if already signed in)' -AsSecureString
    try {
        if ($password.Length -eq 0) {
            return
        }

        # Windows PowerShell otherwise sends non-ASCII characters as question marks.
        $OutputEncoding = [System.Text.UTF8Encoding]::new($false)
        [System.Net.NetworkCredential]::new('', $password).Password |
            docker login --username $Username --password-stdin
        if ($LASTEXITCODE -ne 0) {
            throw "Docker login failed with exit code $LASTEXITCODE."
        }
    } finally {
        $password.Dispose()
    }
}

function Test-DockerBuilder([string] $Name) {
    # Windows PowerShell treats redirected stderr as an error when the builder is missing.
    $ErrorActionPreference = 'Continue'
    docker buildx inspect $Name 2>$null | Out-Null
    return $LASTEXITCODE -eq 0
}

$Mode = Read-Setting $Mode "Type 'build' for a local image or 'publish' for Docker Hub" 'build'
if ($Mode -notin 'build', 'publish') {
    throw "Choose 'build' or 'publish'."
}

$context = Join-Path $PSScriptRoot 'src/OAuch'
$defaultName = 'oauch'
$defaultTag = 'latest'
$tagPrompt = 'Tag'
if ($Mode -eq 'publish') {
    if ([string]::IsNullOrWhiteSpace($DockerHubUsername)) {
        $DockerHubUsername = Read-Host 'Docker Hub username'
    }
    if ([string]::IsNullOrWhiteSpace($DockerHubUsername)) {
        throw 'A Docker Hub username is required to publish.'
    }
    $DockerHubUsername = $DockerHubUsername.Trim()
    if ($DockerHubUsername -cnotmatch '^[a-z0-9][a-z0-9_-]*$') {
        throw 'Enter your Docker Hub username without a registry or repository name.'
    }
    $defaultName = 'oauch-image'
    $defaultTag = Get-Date -Format 'yyyy.MM.dd'
    $tagPrompt = 'Version tag (also publishes latest)'
}

$ImageName = Read-Setting $ImageName 'Image name' $defaultName
if ($ImageName -cnotmatch '^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*$') {
    throw 'Use a lowercase image name without a namespace or tag.'
}

$Tag = Read-Setting $Tag $tagPrompt $defaultTag
if ($Tag -cnotmatch '^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}$') {
    throw 'Invalid Docker tag. Use up to 128 letters, digits, underscores, dots or hyphens, starting with a letter, digit or underscore.'
}

if ($Mode -eq 'build') {
    Invoke-Docker build --tag "${ImageName}:$Tag" $context
    Write-Host "Built ${ImageName}:$Tag locally."
    return
}

$repository = "docker.io/$DockerHubUsername/$ImageName"
$tags = @('--tag', "${repository}:$Tag")
if ($Tag -cne 'latest') {
    $tags += @('--tag', "${repository}:latest")
}

Connect-DockerHub $DockerHubUsername

# Reuse the builder without changing the user's selected builder.
$builder = 'oauch-builder'
if (-not (Test-DockerBuilder $builder)) {
    Invoke-Docker buildx create --name $builder --driver docker-container
}

Invoke-Docker buildx build --builder $builder --pull --push `
    --platform 'linux/amd64,linux/arm64,linux/arm/v7' @tags $context
Write-Host "Published ${repository}:$Tag to Docker Hub."
