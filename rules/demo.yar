rule eicar_test_string {
    meta:
        description = "EICAR antivirus test file"
        weight = "malware"
    strings:
        $eicar = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
    condition:
        $eicar
}
