sub list_dir { my $d = shift; system("ls $d"); }
list_dir($ARGV[0]);
