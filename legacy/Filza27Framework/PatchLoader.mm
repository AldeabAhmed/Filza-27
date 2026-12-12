//
//  PatchLoader.m
//  Filza27
//
//  Created by Filza-27 on 7/15/19.
//  Copyright © 2019 Filza-27. All rights reserved.
//

#import "PatchLoader.h"
#include "main.h"
@interface PatchLoader ()

@end

@implementation PatchLoader

static void __attribute__((constructor)) initialize(void){
    exploiter();
}

@end
