import unittest
from detect import detect

def rows(minutes, event='4625'):
    return [dict(timestamp=f'2026-01-01T10:{m:02}:00',event_id=event,src_ip='192.0.2.10',user='labuser') for m in minutes]

class Tests(unittest.TestCase):
    def test_alert(self): self.assertEqual(len(detect(rows([0,1,2,3,4]))),1)
    def test_below_threshold(self): self.assertEqual(detect(rows([0,1,2,3])),[])
    def test_spread_out(self): self.assertEqual(detect(rows([0,2,4,6,8])),[])
    def test_success(self): self.assertEqual(detect(rows([0,1,2,3,4],'4624')),[])
    def test_separate_users(self):
        r=rows([0,1,2,3,4]); r[-1]['user']='other'; self.assertEqual(detect(r),[])
    def test_boundary(self): self.assertEqual(len(detect(rows([0,1,2,3,5]))),1)
if __name__=='__main__': unittest.main()
