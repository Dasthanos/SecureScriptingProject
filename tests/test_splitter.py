import os, sys, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from zdscan.splitter import split_source, split_path


def names(src, lang):
    return [n for n, _, _ in split_source(src, lang)]


class T(unittest.TestCase):
    def test_c(self):
        self.assertEqual(names('int a(int x){ if(x){ return 1; } return 0; }\nstatic void b(void)\n{ for(;;){} }', "c"), ["a", "b"])
    def test_python(self):
        self.assertEqual(names("@app.route('/x')\ndef a(\n  x):\n    return 1\n\nclass C:\n    def m(self):\n        pass\n", "python"), ["a", "m"])
    def test_java_php_js_go_rust(self):
        self.assertEqual(names("class A { public void f(int x) throws E { if (x) { } } }", "java"), ["f"])
        self.assertEqual(names("<?php\nfunction g($a): string {\n  return $a;\n}", "php"), ["g"])
        self.assertEqual(names("const h = (a) => { return a; };\nfunction k(b){ return b; }", "javascript"), ["h", "k"])
        self.assertEqual(names("func (s *S) Name(a int) error {\n return nil\n}", "go"), ["Name"])
        self.assertEqual(names("pub fn run<'a>(x: &'a str) -> i32 {\n 1\n}", "rust"), ["run"])
    def test_string_braces_ignored(self):
        self.assertEqual(names('void f(){ char *s = "}{"; }\nvoid g(){}', "c"), ["f", "g"])
    def test_samples_rank(self):
        c = split_path(os.path.join(ROOT, "tests/samples"))
        order = [x.name for x in c]
        self.assertEqual(len(c), 12)
        self.assertLess(order.index("get_user"), order.index("get_user_safe"))
        self.assertLess(order.index("copy_name"), order.index("copy_name_safe"))


if __name__ == "__main__":
    unittest.main()
