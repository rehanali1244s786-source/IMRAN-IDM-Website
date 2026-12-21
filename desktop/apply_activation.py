#!/usr/bin/env python3
"""Apply Windows activation hooks to branded Mister Download Manager v0.6.1 source."""
from pathlib import Path
import argparse, shutil
P=Path(__file__).resolve().parent

def replace(text,old,new,path):
    count=text.count(old)
    if count!=1: raise ValueError(f'{path}: anchor count {count}; expected exactly 1. Use v0.6.1 source.')
    return text.replace(old,new,1)

def transform(root):
    base=root/'crates/app'; app=base/'src/app.rs'; lib=base/'src/lib.rs'; cargo=base/'Cargo.toml'; mod=base/'src/activation.rs'
    if mod.exists():raise ValueError('Activation module already exists. Start with a fresh branded tree.')
    a=app.read_text(encoding='utf-8'); l=lib.read_text(encoding='utf-8'); c=cargo.read_text(encoding='utf-8');
    a=replace(a,'pub struct App {\n    rt:', 'pub struct App {\n    activation: crate::activation::Activation,\n    rt:',app)
    a=replace(a,'        App {\n            rt,\n            items,','        App {\n            activation: Default::default(),\n            rt,\n            items,',app)
    a=replace(a,'    pub fn tick(&mut self, ctx: &egui::Context) {\n','    pub fn tick(&mut self, ctx: &egui::Context) {\n        self.activation.poll(ctx);\n        if !self.activation.ready() { return; }\n',app)
    a=replace(a,'    fn ui(&mut self, ui: &mut Ui, frame: &mut eframe::Frame) {\n        self.paint_frame(ui, frame);','    fn ui(&mut self, ui: &mut Ui, frame: &mut eframe::Frame) {\n        if !self.activation.ready() { self.activation.ui(ui); return; }\n        self.paint_frame(ui, frame);',app)
    for name in ['start','start_video','start_gallery','start_remote','start_zip','start_torrent']:
        anchor=f'    fn {name}(&mut self, id: u64, show: bool) {{\n'
        a=replace(a,anchor,anchor+'        if !self.activation.ready() { return; }\n',app)
    l=replace(l,'mod app;\n','mod app;\nmod activation;\n',lib)
    l=replace(l,'            if mdm_cli::downloads(&cli.args) {\n','            if mdm_cli::downloads(&cli.args) {\n                if !activation::cached_valid_blocking() {\n                    eprintln!("IMRAN IDM: activate in the desktop app before downloading.");\n                    return std::process::ExitCode::FAILURE;\n                }\n',lib)
    l=replace(l,'    let headless = headless::asked(&all);\n','    let headless = headless::asked(&all);\n    if headless && !activation::cached_valid_blocking() {\n        eprintln!("IMRAN IDM: valid activation required for the download server.");\n        return std::process::ExitCode::FAILURE;\n    }\n',lib)
    c=replace(c,'reqwest.workspace = true','reqwest = { workspace = true, features = ["json"] }',cargo)
    return {app:a,lib:l,cargo:c,mod:(P/'activation.rs').read_text(encoding='utf-8')}

def main():
    parser=argparse.ArgumentParser();parser.add_argument('source',type=Path);parser.add_argument('--dry-run',action='store_true');args=parser.parse_args();changes=transform(args.source)
    if not args.dry_run:
        for p,value in changes.items():p.write_text(value,encoding='utf-8')
    print(('Verified' if args.dry_run else 'Applied')+' activation hooks: '+', '.join(p.name for p in changes))
if __name__=='__main__':main()
