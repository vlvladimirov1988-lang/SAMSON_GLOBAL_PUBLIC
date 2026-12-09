import base64,json,unittest
from scripts.analyze_candidates import inspect
class CandidateAnalysisTests(unittest.TestCase):
 def test_never_claims_connectivity(self):
  x=inspect("vless://11111111-1111-4111-8111-111111111111@example.com:443?security=tls&sni=example.com&type=ws&path=%2Fws")
  self.assertEqual(x["connectivity"],"NOT_TESTED")
  self.assertEqual(x["protocol"],"VLESS")
 def test_reality_missing_fields_flagged(self):
  x=inspect("vless://11111111-1111-4111-8111-111111111111@example.com:443?security=reality&type=tcp")
  self.assertIn("REALITY",x["blockers"]+x["warnings"])
 def test_vmess_json(self):
  p=base64.b64encode(json.dumps({"add":"edge.example","port":"443","id":"11111111-1111-4111-8111-111111111111","net":"ws","path":"/ws"}).encode()).decode()
  self.assertEqual(inspect("vmess://"+p)["protocol"],"VMESS")
 def test_malformed(self):
  x=inspect("vless://bad"); self.assertEqual(x["verdict"],"MALFORMED"); self.assertEqual(x["connectivity"],"NOT_TESTED")
if __name__=="__main__":unittest.main()
