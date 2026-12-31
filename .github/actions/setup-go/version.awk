# A patch-level go directive can pin Go without a separate toolchain line.
$1 == "go"        { version = "go" $2 }
$1 == "toolchain" { explicit = 1; toolchain = $2 }
END {
    if (explicit) version = toolchain
    print (version == "" ? "(none)" : version)
}
