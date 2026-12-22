Installing a package can run its code on your computer before you use a single line of it.

So I built PROBE. It opens an npm or Python package, or a router's firmware, reads it without running anything, and says in plain English or Arabic what could harm you and what to do about it.

The part I care about most is the score. Another AI agent wrote 40 harmless imitations of real attacks without seeing my detector. On the first try PROBE found 22 and missed 18. After I studied the misses it finds 36, but I had seen the answers by then, so 22 is the honest number.

I also ran it on well-known packages it had never seen. The first version wrongly told me to stop on 6 of 100. The current one did it on 1 of 80 new ones.

Then I gave it its first real router image, and 25 of its 26 warnings were wrong. Invented test files had hidden that from me. After fixing it, one warning is left, and it is true.

It never says a file is safe. The best result is "nothing found".

What would you want to look inside before installing it?
