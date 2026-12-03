import sys

if sys.argv[1:2] == ["scan"]:
    from shieldbot.scan import main
    del sys.argv[1]
else:
    from shieldbot.gui import main

main()
