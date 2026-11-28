"""Prepare notebook imports without replacing Colab's running numerical stack."""
import importlib.metadata
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

DISTRIBUTIONS={'numpy':'numpy','scipy':'scipy','sklearn':'scikit-learn','joblib':'joblib','threadpoolctl':'threadpoolctl','xgboost':'xgboost'}
RESTART_MESSAGE='Restart the notebook session (Runtime > Restart session), then rerun from the first cell. A package on disk differs from one already loaded in memory.'

def installed_versions():
    versions={}
    for module,distribution in DISTRIBUTIONS.items():
        try:versions[module]=importlib.metadata.version(distribution)
        except importlib.metadata.PackageNotFoundError:versions[module]=None
    return versions

def assert_fresh_session(versions):
    for module,version in versions.items():
        loaded=sys.modules.get(module)
        loaded_version=getattr(loaded,'__version__',None)
        if loaded_version and version and loaded_version!=version:
            raise RuntimeError(f'{module}: loaded {loaded_version}, installed {version}. '+RESTART_MESSAGE)

def is_colab():
    try:return importlib.util.find_spec('google.colab') is not None
    except (ModuleNotFoundError,ValueError):return 'google.colab' in sys.modules

def prepare_environment(root,colab=None,required_sklearn=None):
    root=Path(root).resolve()
    versions=installed_versions();assert_fresh_session(versions)
    colab=is_colab() if colab is None else colab
    if colab:
        # NumPy/SciPy are supplied by Colab. Never upgrade/downgrade them here.
        if not versions['numpy'] or not versions['scipy']:
            raise RuntimeError('Colab is missing NumPy/SciPy. Use Runtime > Disconnect and delete runtime, reconnect, and upload the package again to restore its standard environment.')
        candidates={'sklearn':'scikit-learn==1.7.2','joblib':'joblib>=1.3,<2','threadpoolctl':'threadpoolctl>=3.1,<4','xgboost':'xgboost>=2.0'}
        missing=[spec for module,spec in candidates.items() if not versions[module]]
        if required_sklearn and versions['sklearn']!=required_sklearn:
            missing=[spec for spec in missing if not spec.startswith('scikit-learn')]
            missing.append('scikit-learn=='+required_sklearn)
        if missing:
            subprocess.check_call([sys.executable,'-m','pip','install','-q','--no-deps',*missing])
        print('Colab: preserving NumPy/SciPy; '+('requiring scikit-learn '+required_sklearn+' for the frozen model.' if required_sklearn else 'keeping the installed scikit-learn version.'))
    else:
        # Preserve the pinned local environment used to produce the saved reference run.
        required={'numpy':'2.3.5','scipy':'1.16.3','sklearn':'1.7.2','joblib':'1.5.2','threadpoolctl':'3.6.0'}
        changes=[m for m,wanted in required.items() if versions[m]!=wanted]
        if changes:
            if any(m in sys.modules for m in changes):raise RuntimeError(RESTART_MESSAGE+' Run dependency setup before importing the ML libraries.')
            subprocess.check_call([sys.executable,'-m','pip','install','-q','-r',str(root/'requirements.txt')])
    versions=installed_versions();assert_fresh_session(versions)
    # A fresh Python process exercises actual compiled NumPy/SciPy/sklearn imports.
    probe='import bootstrap, numpy, scipy, sklearn, joblib; from sklearn.ensemble import RandomForestClassifier; import json; print(json.dumps({"numpy":numpy.__version__,"scipy":scipy.__version__,"sklearn":sklearn.__version__}))'
    check=subprocess.run([sys.executable,'-c',probe],cwd=root,capture_output=True,text=True)
    if check.returncode:
        recovery=('If restarting does not help, use Runtime > Disconnect and delete runtime, reconnect and rerun this updated notebook with the ZIP.' if colab else 'Reinstall the local requirements in a clean Python environment.')
        raise RuntimeError('The numerical libraries could not import in a fresh process. '+recovery+'\n'+check.stderr[-1800:])
    print('Import check passed:',check.stdout.strip())
    return versions
