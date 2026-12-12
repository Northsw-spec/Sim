# Included licenses and source material

The engine archive contains the full OMNeT++ 6.4.0 and INET 4.7.0 source trees
and their upstream license/copyright files. The additional Python virtual
environments retain each installed distribution's `.dist-info` license files;
OMNeT++/INET retain their nested third-party notices. This directory duplicates
the four top-level runtime licenses for review. See the upstream notices inside
the extracted source tree for each component's exact scope and terms.

* OMNeT++ 6.4.0: Academic Public License 1.1 (non-commercial use); the exact
  license is `OMNeT-Academic-Public-License-1.1.txt`, and corresponding source
  is distributed in `omnetpp-6.4.0/`.
* INET 4.7.0: GNU LGPL version 3; the exact license is `INET-LGPL-3.0.md`, and
  corresponding source is distributed in `inet-4.7.0/`.
* opp_env 0.36.3.261123: GNU LGPL version 3; corresponding Python package
  source and license are retained in `opp-env-venv/`.
* Python 3.12.14: Python Software Foundation License; exact license is
  `Python-PSF-3.12.14.txt`.

The Git repository is public. This package preserves each upstream license
notice and the applicable corresponding source; private intended use does not
remove public redistribution obligations. System shared libraries are not
bundled; they remain separate Debian runtime dependencies listed in the
manifest.
