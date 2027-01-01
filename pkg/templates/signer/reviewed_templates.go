package signer

import (
	"crypto/sha256"
	"encoding/hex"
)

// reviewedTemplates holds the SHA-256 of the JavaScript templates ThreatMate
// publishes that changed after v10.5.5, where the built-in list ends. They come
// from projectdiscovery/nuclei-templates at 76dfd94cabd920a91f65e56a465e8607a09aaaae,
// pushed before the retired key leaked. That key is their only signature, and
// nuclei runs no unsigned JavaScript, so without this list their checks would
// stop. Each was compared with its v10.5.5 version: only EPSS score lines differ.
//
// It works like the built-in list: it vouches for these exact bytes, whatever
// the signature line says. Empty it once the published templates carry a
// signature made with the current key.
var reviewedTemplates = map[string]string{
	"b0c8c1537f0eceba9eb30654472d450e5e3332443849fbe7f8c1921f7f0afec3": "http/cves/2021/CVE-2021-2135.yaml",
	"24fab9045a0d263aed9f33ccb3b0f1432f6406821983331eb58ab37887052636": "http/cves/2025/CVE-2025-53771.yaml",
	"16b093262bf14f8b7565a4ce6db6be72fdff2db5c383ac13cdcc67f20a3ac9ef": "http/cves/2026/CVE-2026-25253.yaml",
	"b6b276add85078f70aa7797d9821214e394e9f950bf2abcfbbc39664446ea2b5": "http/cves/2026/CVE-2026-33439.yaml",
	"019c224da78f41808bfa6179552e674460d0215328cf7b42edd806d589eadd3b": "http/cves/2026/CVE-2026-58644.yaml",
	"d84f3030b4028ac8d21ea10b7794a0cc12a06a82a7adfeebe0036092ef2a9db1": "javascript/cves/2016/CVE-2016-8706.yaml",
	"03bf9c9720224032a65685334e2ce47dac5da82afaf94556cbf678bfd95f92db": "javascript/cves/2019/CVE-2019-6443.yaml",
	"76cb07ee8e30aee580d24bae551a0eb6ec65b015c847abcb6ac6946d895ac7df": "javascript/cves/2019/CVE-2019-9193.yaml",
	"f2cabdfa0d4d146ce30cf1c52e40a9114c5c4fb81031ca3aefe4b2ca9b3158d1": "javascript/cves/2020/CVE-2020-4429.yaml",
	"5a45b340d8832f78b3e1a8810eb7153e79b88603ebd405de1458c989cbd6d801": "javascript/cves/2020/CVE-2020-7247.yaml",
	"edc7242a6bed31b8609d91652692d9d3d79f0d8395f5e4315aa33283bd2c41f5": "javascript/cves/2021/CVE-2021-27877.yaml",
	"b23b7c0bd3c63c2ac10b57ee854d78eb67faddc3f98e2ebd6931c74588bb4304": "javascript/cves/2023/CVE-2023-45249.yaml",
	"b1aa451f7defee589510094dab809662a6002213b7c183002ba24d31f56a41f0": "javascript/cves/2023/CVE-2023-48795.yaml",
	"90ca2c7e9b82196c6ffc5a29588713452790cb82a591ab2f7569180d75587311": "javascript/cves/2024/CVE-2024-47176.yaml",
	"0ac5e5c6010e2411bbd32b7fc0239cc22d7140ee9f17c307f4d3f07abfc8cdd4": "javascript/cves/2025/CVE-2025-34469.yaml",
	"27d639b6dd0227e0308081c1c73dfb7aa9feb0870186dcec708836ad892a1868": "javascript/cves/2026/CVE-2026-116779.yaml",
	"2686ff7398bd33737a52353d057ff6f5dd1c061d3c54b03d082d508382aa0521": "javascript/cves/2026/CVE-2026-127027.yaml",
	"65a82cfafcb777db4a976c39b51330e08d1ffdc3c509614d7d1e1e4ad8080ab2": "javascript/cves/2026/CVE-2026-15409.yaml",
	"5081874941f8dba75e65de77edca6c1aaa7b7f787c69319ee0f3581afd689756": "javascript/cves/2026/CVE-2026-16232.yaml",
	"69daa75b2e509ffa9c1ee508ea39e6570dd76906c73f841eb1ca699e47a88157": "javascript/cves/2026/CVE-2026-27886.yaml",
	"f3089f8619d44dbba2da6e96ed140d29051cd162d80473719d4d0da95f2bad54": "javascript/cves/2026/CVE-2026-33453.yaml",
	"9ebb1f460323ab648a43cd23d7a5c2919f22d96dccf1609de70f3835e8da1c6b": "javascript/cves/2026/CVE-2026-39363.yaml",
	"acc1a09e96647872f0a413cd67cfb32e05f8769c6a6b2d5c9c06f778d4979e09": "javascript/cves/2026/CVE-2026-4480.yaml",
	"0a1296eeca2d4862836c1cb60ff9ed0cddcce4d0c96bba12c869444c95a1bb5f": "javascript/cves/2026/CVE-2026-55040.yaml",
	"e2c08401a28212b8b22be9fe4a613bcd8a911b8f5ea541b86263efb62afe1009": "javascript/cves/2026/CVE-2026-83548.yaml",
}

func isReviewedTemplate(sum [sha256.Size]byte) bool {
	_, ok := reviewedTemplates[hex.EncodeToString(sum[:])]
	return ok
}
