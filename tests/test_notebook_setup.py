"""Regression checks for replacing an already-loaded Colab NumPy installation."""
import contextlib,io,subprocess,sys,types,unittest
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
import notebook_setup as setup

class SetupTests(unittest.TestCase):
    def versions(self):return {'numpy':'2.0.2','scipy':'1.14.1','sklearn':'1.9.0','joblib':'1.5.2','threadpoolctl':'3.6.0','xgboost':'2.1.4'}
    def test_healthy_colab_keeps_existing_packages_even_when_sklearn_differs(self):
        versions=self.versions()
        with patch.object(setup,'installed_versions',return_value=versions),patch.object(setup,'assert_fresh_session'),patch.object(setup.subprocess,'check_call') as pip,patch.object(setup.subprocess,'run',return_value=subprocess.CompletedProcess([],0,'{}','')):
            setup.prepare_environment(ROOT,colab=True);pip.assert_not_called()
    def test_missing_sklearn_cannot_replace_numpy_or_scipy(self):
        versions=self.versions();versions['sklearn']=None
        with patch.object(setup,'installed_versions',return_value=versions),patch.object(setup,'assert_fresh_session'),patch.object(setup.subprocess,'check_call') as pip,patch.object(setup.subprocess,'run',return_value=subprocess.CompletedProcess([],0,'{}','')):
            setup.prepare_environment(ROOT,colab=True);args=pip.call_args.args[0]
            self.assertIn('--no-deps',args);self.assertIn('scikit-learn==1.7.2',args);self.assertFalse(any(x.startswith(('numpy','scipy')) for x in args))
    def test_loaded_and_installed_numpy_mismatch_requires_restart(self):
        fake=types.SimpleNamespace(__version__='2.0.2')
        with patch.dict(sys.modules,{'numpy':fake}):
            with self.assertRaisesRegex(RuntimeError,'Restart'):setup.assert_fresh_session({'numpy':'2.3.5'})
    def test_failed_compiled_import_does_not_auto_replace_base_libraries(self):
        with patch.object(setup,'installed_versions',return_value=self.versions()),patch.object(setup,'assert_fresh_session'),patch.object(setup.subprocess,'check_call') as pip,patch.object(setup.subprocess,'run',return_value=subprocess.CompletedProcess([],1,'','ImportError: NumPy')):
            with self.assertRaisesRegex(RuntimeError,'fresh process'):setup.prepare_environment(ROOT,colab=True)
            pip.assert_not_called()
    def test_missing_colab_numpy_requests_clean_runtime(self):
        versions=self.versions();versions['numpy']=None
        with patch.object(setup,'installed_versions',return_value=versions),patch.object(setup,'assert_fresh_session'),patch.object(setup.subprocess,'check_call') as pip:
            with self.assertRaisesRegex(RuntimeError,'Disconnect and delete'):setup.prepare_environment(ROOT,colab=True)
            pip.assert_not_called()
    def test_frozen_model_version_changes_sklearn_only(self):
        with patch.object(setup,'installed_versions',return_value=self.versions()),patch.object(setup,'assert_fresh_session'),patch.object(setup.subprocess,'check_call') as pip,patch.object(setup.subprocess,'run',return_value=subprocess.CompletedProcess([],0,'{}','')):
            setup.prepare_environment(ROOT,colab=True,required_sklearn='1.7.2');args=pip.call_args.args[0]
            self.assertIn('--no-deps',args);self.assertEqual(args[-1],'scikit-learn==1.7.2');self.assertFalse(any(x.startswith(('numpy','scipy')) for x in args))

if __name__=='__main__':unittest.main(verbosity=2)
