from setuptools import setup


def get_extras(rel_path):
	with open(rel_path, encoding='utf-8') as f:
		extras = [line for line in f.read().splitlines() if line.strip() and not line.startswith('#')]
	return extras


def get_version(rel_path):
	with open(rel_path, encoding='utf-8') as f:
		for line in f.read().splitlines():
			if line.startswith('__version__'):
				delim = '"' if '"' in line else "'"
				return line.split(delim)[1]
	raise RuntimeError('Não foi possível encontrar a versão em homoscan.py')


setup(
	name='nks1097-homoscan',
	version=get_version('homoscan.py'),
	author='Natanael Krindges',
	author_email='natanael1097@gmail.com',
	description='NKS1097 - HomoScan: Motor de detecção de ataques homográficos IDN, typosquatting e grau de correlação visual (0% a 100%)',
	long_description='Projeto NKS1097 - HomoScan por Natanael Krindges (@nks1097)',
	url='https://github.com/nks1097',
	license='ASL 2.0',
	py_modules=['homoscan'],
	entry_points={
		'console_scripts': ['homoscan=homoscan:run']
	},
	install_requires=[],
	extras_require={
		'full': get_extras('requirements.txt'),
	},
	classifiers=[
		'Programming Language :: Python :: 3',
		'License :: OSI Approved :: Apache Software License',
		'Operating System :: OS Independent',
	],
)
