/* Example YARA rule shipped for smoke-testing ONLY.
   It flags the ThreatGuard EICAR-style test marker string, not real malware.
   Add your own rules here (*.yar / *.yara) and install yara-python to enable. */
rule ThreatGuard_EICAR_Test_Marker
{
    meta:
        description = "Matches the provided EICAR-style test string used in tests"
        author = "ThreatGuard AI"
    strings:
        $t = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $t
}
