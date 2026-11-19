import "hash"

rule ShieldBot_EICAR_Verification {
    meta:
        description = "Exact digest of the standard EICAR non-malicious test file"
    condition:
        filesize == 68 and hash.sha256(0, filesize) == "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
}
