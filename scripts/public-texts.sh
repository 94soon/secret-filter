#!/usr/bin/env sh
# Downloads documentation, source code and test data of public projects into a new
# folder, always the same files. They stand for the texts that hold no secret of a
# user. Translations are left out.
#
#   sh scripts/public-texts.sh FOLDER      (needs curl)
set -eu

mkdir "$1"
cd "$1"
if command -v sha256sum > /dev/null; then sum=sha256sum; else sum="shasum -a 256"; fi

while read -r name commit sha256 left_out; do
  curl -fsSL "https://github.com/$name/archive/$commit.tar.gz" -o source.tar.gz
  echo "$sha256  source.tar.gz" | $sum -c - > /dev/null
  mkdir "${name#*/}"
  tar -xzf source.tar.gz -C "${name#*/}" --strip-components 1 --exclude "$left_out"
  rm source.tar.gz
done << 'PROJECTS'
git/git 9a2fb147f2c61d0cab52c883e7e26f5b7948e3ed 8b10342a49e19a02c2bcd32d77bde33d5ce88318b6d91c5dee5d7c85fcddb038 *.po
rust-lang/book 0dc9b6b273e51160f839868c1b8287a4e4221cec 457f169a12860c3d625f24daf590a609f1032f0beda77edca86e859812636bba *.po
django/django 47fe39af56ecd0ad73b9c7562511015e96b91b80 c5d999d1f226a8cb2f93974a9940de77f77d9927ecb57d0de21adb6b654680db */locale/*
docker/compose d9423f6872586c5cd9e1dd761bd5a8f02113a93c de800aa47273cde9a0eaf08057dc97dbfe8198525f64e7901a7403f851393084 *.po
PROJECTS
echo "$1: $(find . -type f | wc -l) files"
