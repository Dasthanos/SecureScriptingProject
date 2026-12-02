import os, sys, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from zdscan.splitter import split_source, split_path, split_text, guess_lang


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

    def test_scripts_never_zero(self):
        c = split_path(os.path.join(ROOT, "tests/samples_scripts"))
        got = {(os.path.basename(x.file), x.name) for x in c}
        for want in [("backup.sh", "cleanup"), ("backup.sh", "run_hook"), ("run.ps1", "Invoke-Task"),
                     ("list.pl", "list_dir"), ("cleanup", "<top-level>"), ("list.rb", "<top-level>"),
                     ("clean.bat", "<top-level>")]:
            self.assertIn(want, got)
        langs = {os.path.basename(x.file): x.lang for x in c}
        self.assertEqual(langs["cleanup"], "python")          # shebang, no extension
        self.assertEqual(langs["run.ps1"], "powershell")
    def test_caller_context(self):
        c = [x for x in split_path(os.path.join(ROOT, "tests/samples_scripts")) if x.name == "cleanup"][0]
        self.assertIn('cleanup "$1"', c.context)
    def test_top_level_python(self):
        src = 'import os\n\ndef f(x):\n    return x\n\nos.system("rm " + input())\n'
        self.assertEqual(names(src, "python"), ["f", "<top-level>"])
        self.assertEqual(names('"""doc"""\nimport os\n\ndef f():\n    pass\n', "python"), ["f"])
    def test_long_function_windows_not_truncated(self):
        big = "def f(x):\n" + "\n".join(f"    y{i} = x + {i}" for i in range(200))
        c = sorted(split_text(big, "big.py"), key=lambda x: x.start)
        self.assertEqual([x.part for x in c], ["1/3", "2/3", "3/3"])
        self.assertEqual(c[-1].end, 201)
        self.assertLess(c[1].start, c[0].end)                    # windows overlap
        self.assertIn("def f(x):", c[1].context)
    def test_unknown_single_file_and_guess(self):
        self.assertEqual(guess_lang("<?php echo $_GET['a'];"), "php")
        self.assertEqual(guess_lang("param($x)\nInvoke-Expression $x"), "powershell")
        self.assertEqual(guess_lang("hello world"), "text")
        self.assertEqual(len(split_text("anything at all", "notes.weird")), 1)


if __name__ == "__main__":
    unittest.main()
