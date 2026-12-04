import sys

from shieldbot.__main__ import _COMMANDS, main

if len(sys.argv) > 1 and (sys.argv[1] in _COMMANDS or sys.argv[1] in ("-h", "--help", "--version")):
    main()
else:
    sys.argv[1:1] = ["gui"]
    main()
