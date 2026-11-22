rule eicar_test_string {
    meta:
        description = "EICAR antivirus test file"
        weight = "malware"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        // EICAR spec: the file starts with the 68-byte string and is at most
        // 128 bytes. Without this, any file that merely quotes the string
        // (shell history, a search index, this repo's tests) is "malware".
        $eicar at 0 and filesize <= 128
}
